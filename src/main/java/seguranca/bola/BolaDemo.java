package seguranca.bola;

import seguranca.bola.after.OrderApi;
import seguranca.bola.bfla.Request;
import seguranca.bola.bfla.Response;
import seguranca.bola.bfla.after.SecuredRouter;
import seguranca.bola.bfla.before.OpenRouter;
import seguranca.bola.bopla.Account;
import seguranca.bola.ssrf.Dns;
import seguranca.bola.ssrf.Importer;
import seguranca.bola.ssrf.Internet;
import seguranca.bola.ssrf.after.SafeImporter;
import seguranca.bola.ssrf.before.StringDenyListImporter;
import seguranca.bola.ssrf.before.UrlImporter;
import seguranca.bola.ssrf.before.ValidateThenRefetchImporter;
import seguranca.common.Checks;
import seguranca.common.Console;

import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.IntStream;

/**
 * 05 · STRIDE e OWASP API Top 10: BOLA (API1:2023) é o caso mais comum de Information Disclosure
 * e Elevation of Privilege em APIs. O exemplo mostra a falha, a enumeração e a correção (cenários 1 a 4).
 * Os cenários 5 a 9 cobrem os riscos do Top 10 que não têm casa em outro caderno: API3 (BOPLA), API5 (BFLA)
 * e API7 (SSRF). Os demais riscos estão no mapa da página, com link para onde cada um é tratado.
 */
public final class BolaDemo {

    private static final String MALLORY = "mallory";

    private BolaDemo() {
    }

    public static void main(String[] args) {
        vulnerableEndpoint();
        correctedEndpoint();
        enumeration();
        missingAndForeignLookLikeTheSame();
        propertyLevelBefore();
        propertyLevelAfter();
        functionLevel();
        ssrfBefore();
        ssrfAfter();
        Console.title("Concluído: todas as conferências passaram");
    }

    static void vulnerableEndpoint() {
        Console.title("Cenário 1 — Antes: mallory lê o pedido do bob pelo ID");
        var api = new seguranca.bola.before.OrderApi();
        seed(api::add);
        Optional<Order> leaked = api.getOrder(MALLORY, "2");
        Console.say("GET /orders/2 com token da mallory → %s", leaked.map(Order::item).orElse("404"));
        Checks.that(leaked.isPresent(), "versão vulnerável devolve o pedido alheio");
    }

    static void correctedEndpoint() {
        Console.title("Cenário 2 — Depois: o dono lê, o alheio não");
        var api = new OrderApi();
        seed(api::add);
        Console.say("alice lê o pedido 1 (dela) → %s", api.getOrder("alice", "1").map(Order::item).orElse("404"));
        Console.say("mallory lê o pedido 2 (do bob) → %s", api.getOrder(MALLORY, "2").map(Order::item).orElse("404"));
        Checks.equal("notebook", api.getOrder("alice", "1").orElseThrow().item(), "o dono lê o próprio pedido");
        Checks.that(api.getOrder(MALLORY, "2").isEmpty(), "pedido alheio é negado");
    }

    static void enumeration() {
        Console.title("Cenário 3 — Enumeração de IDs sequenciais");
        var vulnerable = new seguranca.bola.before.OrderApi();
        var corrected = new OrderApi();
        seed(vulnerable::add);
        seed(corrected::add);
        long leakedBefore = IntStream.rangeClosed(1, 5).mapToObj(String::valueOf)
                .filter(id -> vulnerable.getOrder(MALLORY, id).isPresent()).count();
        long leakedAfter = IntStream.rangeClosed(1, 5).mapToObj(String::valueOf)
                .filter(id -> corrected.getOrder(MALLORY, id).isPresent()).count();
        Console.say("pedidos vazados  — antes: %d de 5 | depois: %d de 5", leakedBefore, leakedAfter);
        Checks.equal(5L, leakedBefore, "sem checagem, a enumeração vaza tudo");
        Checks.equal(0L, leakedAfter, "com checagem, a enumeração não vaza nada");
    }

    static void missingAndForeignLookLikeTheSame() {
        Console.title("Cenário 4 — Pedido inexistente e pedido alheio: mesma resposta");
        var api = new OrderApi();
        seed(api::add);
        boolean foreign = api.getOrder(MALLORY, "2").isEmpty();
        boolean missing = api.getOrder(MALLORY, "999").isEmpty();
        Console.say("pedido do bob para a mallory  → 404 (vazio: %s)", foreign);
        Console.say("pedido inexistente para a mallory → 404 (vazio: %s)", missing);
        Checks.that(foreign == missing, "as duas respostas devem ser iguais para não vazar existência");
    }

    // ---- Cenários 5 a 9

    private static final Account ALICE = new Account("u1", "Alice", "alice@example.org", Role.USER, 73, "hash-secreto");

    static void propertyLevelBefore() {
        Console.title("Cenário 5 — API3 antes: o PATCH grava o que vier e o GET devolve tudo");
        var api = new seguranca.bola.bopla.before.AccountApi();
        var body = Map.<String, Object>of("name", "Alice B", "role", "admin", "riskScore", 0);
        Account patched = api.patch(ALICE, body);
        Console.say("PATCH {name, role:\"admin\", riskScore:0} como USER → role=%s riskScore=%d",
                patched.role(), patched.riskScore());
        Console.say("GET como USER → campos %s", api.read(patched).keySet());
        Checks.equal(Role.ADMIN, patched.role(), "mass assignment: o usuário virou admin");
        Checks.equal(0, patched.riskScore(), "mass assignment: o score interno foi zerado");
        Checks.that(api.read(patched).containsKey("passwordHash"), "exposição excessiva: o hash da senha saiu na resposta");
    }

    static void propertyLevelAfter() {
        Console.title("Cenário 6 — API3 depois: listas de campos por função");
        var api = new seguranca.bola.bopla.after.AccountApi();
        var escalate = api.patch(Role.USER, ALICE, Map.of("name", "Alice B", "role", "admin"));
        Console.say("PATCH {name, role} como USER → %d, campos recusados %s", escalate.status(), escalate.rejected());
        var honest = api.patch(Role.USER, ALICE, Map.of("name", "Alice B"));
        Console.say("PATCH {name} como USER → %d, name=%s", honest.status(), honest.account().name());
        var promote = api.patch(Role.ADMIN, ALICE, Map.of("role", "admin"));
        Console.say("PATCH {role} como ADMIN → %d, role=%s", promote.status(), promote.account().role());
        Console.say("GET como USER  → campos %s", api.read(Role.USER, ALICE).keySet());
        Console.say("GET como ADMIN → campos %s", api.read(Role.ADMIN, ALICE).keySet());
        Checks.equal(400, escalate.status(), "o USER não grava role");
        Checks.equal(Role.USER, escalate.account().role(), "a conta não mudou");
        Checks.equal(200, honest.status(), "o campo permitido passa");
        Checks.equal(Role.ADMIN, promote.account().role(), "o ADMIN grava role");
        Checks.equal(400, api.patch(Role.ADMIN, ALICE, Map.of("passwordHash", "x")).status(), "ninguém grava passwordHash pela API");
        Checks.that(!api.read(Role.ADMIN, ALICE).containsKey("passwordHash"), "ninguém lê passwordHash pela API");
        Checks.that(!api.read(Role.USER, ALICE).containsKey("riskScore"), "o score interno não sai para o USER");
    }

    static void functionLevel() {
        Console.title("Cenário 7 — API5: autenticado não é função de administrador");
        Function<Request, Response> deleteUser = r -> new Response(200, "usuário " + r.path().substring("/users/".length()) + " apagado");
        Function<Request, Response> myOrders = r -> new Response(200, "pedidos de " + r.userId());

        var open = new OpenRouter();
        open.route("DELETE /users/{id}", deleteUser);
        open.route("GET /orders/mine", myOrders);
        var secured = new SecuredRouter();
        secured.route("DELETE /users/{id}", Role.ADMIN, deleteUser);
        secured.route("GET /orders/mine", Role.USER, myOrders);

        var mallory = new Request("DELETE", "/users/42", MALLORY, Role.USER);
        var root = new Request("DELETE", "/users/42", "root", Role.ADMIN);
        var mine = new Request("GET", "/orders/mine", MALLORY, Role.USER);
        var anonymous = new Request("DELETE", "/users/42", null, null);

        Console.say("antes  — mallory (USER) DELETE /users/42 → %d", open.handle(mallory).status());
        Console.say("depois — mallory (USER) DELETE /users/42 → %d", secured.handle(mallory).status());
        Console.say("depois — root (ADMIN)   DELETE /users/42 → %d", secured.handle(root).status());
        Console.say("depois — mallory (USER) GET /orders/mine → %d", secured.handle(mine).status());
        Console.say("depois — sem token      DELETE /users/42 → %d", secured.handle(anonymous).status());
        Checks.equal(200, open.handle(mallory).status(), "antes, qualquer autenticado apaga usuário");
        Checks.equal(403, secured.handle(mallory).status(), "depois, o USER é negado");
        Checks.equal(200, secured.handle(root).status(), "o ADMIN continua podendo");
        Checks.equal(200, secured.handle(mine).status(), "a função de USER continua funcionando");
        Checks.equal(401, secured.handle(anonymous).status(), "sem token é 401, não 403");
        try {
            secured.route("POST /users/{id}/reset", null, deleteUser);
            Checks.that(false, "deveria recusar rota sem função mínima");
        } catch (NullPointerException e) {
            Console.say("registrar rota sem função mínima → recusado na inicialização: %s", e.getMessage());
        }
    }

    private static final Map<String, String> NAMES = Map.of(
            "example.test", "203.0.113.10",
            "internal.attacker.test", "127.0.0.1");

    private static final String[][] ATTACKS = {
            {"metadados da nuvem", "http://169.254.169.254/latest/meta-data/"},
            {"console de administração em localhost", "http://localhost:8080/admin"},
            {"o mesmo localhost, escrito como inteiro", "http://2130706433/admin"},
            {"nome do atacante que resolve para 127.0.0.1", "http://internal.attacker.test/admin"},
    };

    static void ssrfBefore() {
        Console.title("Cenário 8 — API7 antes: importar de URL alcança a rede interna");
        var dns = Dns.fixed(withLocalhost());
        var net = new Internet();
        var open = new UrlImporter(dns, net);
        var deny = new StringDenyListImporter(dns, net);
        Console.say("sem nenhuma checagem:");
        for (String[] a : ATTACKS) {
            String got = open.importFrom(a[1]);
            Console.say("  %-45s → %s", a[0], got);
            Checks.that(got.equals(Internet.METADATA) || got.equals(Internet.ADMIN_CONSOLE), "vazou: " + a[0]);
        }
        Console.say("com lista de bloqueio por texto do host:");
        for (String[] a : ATTACKS) {
            Console.say("  %-45s → %s", a[0], attempt(deny, a[1]));
        }
        Checks.that(blocked(deny, ATTACKS[0][1]), "o texto 169.254.169.254 é barrado");
        Checks.that(blocked(deny, ATTACKS[1][1]), "o texto localhost é barrado");
        Checks.that(!blocked(deny, ATTACKS[2][1]), "o inteiro 2130706433 passa pela lista de texto");
        Checks.that(!blocked(deny, ATTACKS[3][1]), "um nome que resolve para 127.0.0.1 passa pela lista de texto");
        var rebinding = new ValidateThenRefetchImporter(Dns.rebinding("rebind.attacker.test", "203.0.113.10", "169.254.169.254"), new Internet());
        String rebound = rebinding.importFrom("http://rebind.attacker.test/");
        Console.say("valida o IP e reconecta pelo nome (DNS rebinding) → %s", rebound);
        Checks.equal(Internet.METADATA, rebound, "a segunda resolução apontou para os metadados");
    }

    static void ssrfAfter() {
        Console.title("Cenário 9 — API7 depois: resolver uma vez, validar o IP e conectar nele");
        var net = new Internet();
        var safe = new SafeImporter(Dns.fixed(withLocalhost()), net);
        for (String[] a : ATTACKS) {
            Console.say("%-45s → %s", a[0], attempt(safe, a[1]));
            Checks.that(blocked(safe, a[1]), "bloqueado: " + a[0]);
        }
        Console.say("esquema file:///etc/passwd → %s", attempt(safe, "file:///etc/passwd"));
        Checks.that(blocked(safe, "file:///etc/passwd"), "esquema file: não é permitido");
        Console.say("URL legítima http://example.test/feed → %s", attempt(safe, "http://example.test/feed"));
        Checks.equal(Internet.PUBLIC_PAGE, safe.importFrom("http://example.test/feed"), "o destino público continua funcionando");

        var rebindNet = new Internet();
        var rebinding = new SafeImporter(Dns.rebinding("rebind.attacker.test", "203.0.113.10", "169.254.169.254"), rebindNet);
        String body = rebinding.importFrom("http://rebind.attacker.test/");
        Console.say("DNS rebinding: a conexão foi para %s → %s", rebindNet.contacted(), body);
        Checks.equal(Internet.PUBLIC_PAGE, body, "com uma só resolução, o rebinding não tem segunda chance");
        Checks.equal(java.util.List.of("203.0.113.10"), rebindNet.contacted(), "só o IP validado foi contatado");
        Checks.that(!net.contacted().contains("169.254.169.254") && !net.contacted().contains("127.0.0.1"),
                "nenhum IP interno foi contatado");
    }

    private static Map<String, String> withLocalhost() {
        var m = new java.util.HashMap<>(NAMES);
        m.put("localhost", "127.0.0.1");
        return m;
    }

    private static String attempt(Importer importer, String url) {
        try {
            return importer.importFrom(url);
        } catch (IllegalArgumentException e) {
            return "recusado (" + e.getMessage() + ")";
        }
    }

    private static boolean blocked(Importer importer, String url) {
        try {
            importer.importFrom(url);
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    private static void seed(java.util.function.Consumer<Order> add) {
        add.accept(new Order("1", "alice", "notebook"));
        add.accept(new Order("2", "bob", "monitor"));
        add.accept(new Order("3", "alice", "teclado"));
        add.accept(new Order("4", "bob", "mouse"));
        add.accept(new Order("5", "bob", "cabo"));
    }
}
