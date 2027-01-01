package seguranca.auth;

import static seguranca.common.Console.title;

import seguranca.common.Checks;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;

/**
 * Demo de autenticação: sessão no servidor × token assinado (JWT), em 8 cenários.
 * Acompanhe a saída junto com docs/nivel-1/04-session-vs-jwt.html.
 *
 * Tudo roda com relógio simulado e sementes fixas. As latências do store são um modelo declarado
 * em {@link SessionStore}; o custo de validar um JWT é uma premissa declarada (JWT_VERIFY_US), não uma medição.
 */
public class AuthDemo {

    static final Random KEYS = new Random(67);

    public static void main(String[] args) {
        Locale.setDefault(Locale.forLanguageTag("pt-BR"));
        double jwtVerifyUs = scenario1_costPerRequest();
        scenario2_storeOutage();
        scenario3_revocation();
        scenario4_refreshTokens();
        scenario5_keyRotation();
        scenario6_tokenSize();
        scenario7_gatewayOrServices(jwtVerifyUs);
        scenario8_clocks();
    }

    // ---------------------------------------------------------------------------------------
    /** Premissa (não é medição): custo de CPU de validar um JWT HS256 localmente; ordem de grandeza de microssegundos. */
    static final double JWT_VERIFY_US = 2.0;


    /** Cada requisição autenticada: uma consulta ao store × uma conta de HMAC local. */
    static double scenario1_costPerRequest() {
        title("Cenário 1 — Custo por requisição: 200 mil requisições de 20 mil usuários, 10 servidores de aplicação");
        int users = 20_000, requests = 200_000, servers = 10;
        Random rnd = new Random(1);
        SessionStore store = new SessionStore(11);
        String[] sid = new String[users];
        for (int u = 0; u < users; u++) sid[u] = store.create("u" + u, 0);
        store.reads = 0;

        double[] noCache = new double[requests], withCache = new double[requests];
        SessionStore.LocalCache[] caches = new SessionStore.LocalCache[servers];
        for (int s = 0; s < servers; s++) caches[s] = new SessionStore.LocalCache(5);
        long readsNoCache, readsCache;
        for (int i = 0; i < requests; i++) {
            int u = rnd.nextInt(users);
            double[] l = {0};
            store.get(sid[u], l);
            noCache[i] = l[0];
        }
        readsNoCache = store.reads;
        store.reads = 0;
        Random r2 = new Random(1);
        for (int i = 0; i < requests; i++) {
            long now = i / 1000;                         // 1.000 req/s
            int u = r2.nextInt(users);
            SessionStore.LocalCache c = caches[r2.nextInt(servers)];
            double[] l = {0.002};                        // ~2 µs para olhar o mapa local
            if (c.get(sid[u], now) == null) c.put(sid[u], store.get(sid[u], l), now);
            withCache[i] = l[0];
        }
        readsCache = store.reads;
        long hits = Arrays.stream(caches).mapToLong(c -> c.hits).sum();

        // JWT: validação local de verdade (conta quantos passam); o custo de CPU é a premissa JWT_VERIFY_US
        byte[] key = newKey();
        Map<String, byte[]> keys = Map.of("k1", key);
        String[] tokens = new String[1000];
        for (int i = 0; i < tokens.length; i++) tokens[i] = Jwt.sign("k1", key, new Jwt.Claims("u" + i, 1, 0, 0, 3600, "cliente"));
        int n = 200_000;
        int ok = 0;
        for (int i = 0; i < n; i++) if (Jwt.verify(tokens[i % 1000], keys, 10, 0) == Jwt.Check.OK) ok++;
        double us = JWT_VERIFY_US;
        Checks.equal((long) requests, readsNoCache, "sem cache, toda requisição consulta o store");
        Checks.equal(requests - hits, readsCache, "com cache, só as faltas consultam o store");
        Checks.that(readsCache < readsNoCache, "o cache local corta alguma consulta");
        Checks.equal(n, ok, "todo JWT assinado com a chave certa e dentro do prazo é válido");

        System.out.printf("  %-34s %14s %10s %10s%n", "", "consultas ao store", "p50", "p99");
        System.out.printf("  %-34s %14s %9.2f ms %8.2f ms%n", "sessão, sem cache", fmt(readsNoCache), pct(noCache, 50), pct(noCache, 99));
        System.out.printf("  %-34s %14s %9.2f ms %8.2f ms%n", "sessão, cache local de 5 s", fmt(readsCache), pct(withCache, 50), pct(withCache, 99));
        System.out.printf("  %-34s %14s %9.4f ms %10s%n", "JWT (HS256), validação local*", "0", us / 1000, "—");
        System.out.printf("  cache local: %.1f%% de acerto · JWT: %d de %d válidos · * premissa: %.1f µs de CPU por validação HS256%n",
                100.0 * hits / requests, ok, n, us);
        System.out.println("  » A sessão custa uma ida à rede por requisição. Com 10 servidores e 20 mil usuários, o cache de 5 s quase não acerta:");
        System.out.println("    cada usuário volta a um servidor diferente. O JWT troca a rede por alguns microssegundos de CPU.");
        return us;
    }

    /** O store de sessões cai 30 s: quem depende dele a cada requisição cai junto. */
    static void scenario2_storeOutage() {
        title("Cenário 2 — O store de sessões cai das 60 s às 90 s (1.000 req/s, 20 mil usuários, 120 s)");
        int users = 20_000, rate = 1000, duration = 120;
        System.out.printf("  %-44s %10s %10s%n", "", "falhas", "% do total");
        int[] failsBy = new int[4];
        int mi = 0;
        for (String mode : List.of("sessão, sem cache", "sessão, cache local de 5 s", "sessão, cache local de 60 s", "JWT de 5 min + refresh no store")) {
            Random rnd = new Random(2);
            SessionStore store = new SessionStore(22);
            String[] sid = new String[users];
            for (int u = 0; u < users; u++) sid[u] = store.create("u" + u, 0);
            long[] exp = new long[users];
            Random phase = new Random(3);
            for (int u = 0; u < users; u++) exp[u] = phase.nextInt(300);   // tokens emitidos em momentos diferentes
            SessionStore.LocalCache[] caches = new SessionStore.LocalCache[10];
            long ttl = mode.contains("60 s") ? 60 : 5;
            for (int s = 0; s < 10; s++) caches[s] = new SessionStore.LocalCache(ttl);
            int fails = 0, total = 0;
            for (int i = 0; i < rate * duration; i++) {
                long now = i / rate;
                store.up = !(now >= 60 && now < 90);
                int u = rnd.nextInt(users);
                total++;
                double[] l = {0};
                try {
                    if (mode.startsWith("JWT")) {
                        if (now >= exp[u]) {                        // access token venceu: precisa do refresh (store)
                            store.get(sid[u], l);
                            exp[u] = now + 300;
                        }
                    } else if (mode.contains("cache local")) {
                        SessionStore.LocalCache c = caches[rnd.nextInt(10)];
                        if (c.get(sid[u], now) == null) c.put(sid[u], store.get(sid[u], l), now);
                    } else {
                        store.get(sid[u], l);
                    }
                } catch (IllegalStateException e) {
                    fails++;
                }
            }
            System.out.printf("  %-44s %10s %9.1f%%%n", mode, fmt(fails), 100.0 * fails / total);
            Checks.that(fails <= 30 * rate, "só falha quem consulta o store nos 30 s de queda");
            failsBy[mi++] = fails;
        }
        Checks.equal(30 * rate, failsBy[0], "sem cache, toda requisição dos 30 s de queda falha");
        Checks.that(failsBy[1] <= failsBy[0], "o cache de 5 s não piora nada");
        Checks.that(failsBy[2] < failsBy[1], "o cache de 60 s segura mais que o de 5 s");
        Checks.that(failsBy[3] < failsBy[2], "o JWT só depende do store na hora do refresh");
        System.out.println("  » Com sessão, o store fora do ar derruba toda requisição autenticada: 30 s × 1.000 req/s.");
        System.out.println("  » O JWT só precisa do store para renovar. Na queda, falha só quem tinha o token vencendo naqueles 30 s (~10% dos usuários).");
        System.out.println("  » Um cache local, mesmo de 60 s, segura pouco: cada usuário cai em servidores diferentes. E cobra o preço do JWT: revogação atrasada.");
    }

    /** Conta comprometida às t: quanto tempo a credencial velha ainda funciona. */
    static void scenario3_revocation() {
        title("Cenário 3 — Revogação: 1.000 contas fazem logout (ou são comprometidas); a credencial velha tenta a cada 10 s");
        int n = 1000;
        String[] modes = {"sessão (store)", "sessão + cache local de 5 s", "JWT de 15 min, sem revogação", "JWT de 5 min, sem revogação",
                "JWT de 5 min + lista de revogação", "JWT de 5 min + versão do usuário (cache 30 s)"};
        System.out.printf("  %-48s %14s %14s %18s%n", "", "janela média", "janela máxima", "consultas/req");
        double[] avg = new double[modes.length], perReq = new double[modes.length];
        int mi = 0;
        for (String mode : modes) {
            Random rnd = new Random(4);
            double sum = 0, max = 0;
            double lookups = 0, reqs = 0;
            for (int i = 0; i < n; i++) {
                long ttl = mode.contains("15 min") ? 900 : 300;
                double issued = -rnd.nextDouble() * ttl;            // token emitido algum tempo antes do logout
                double cacheAge = rnd.nextDouble() * (mode.contains("cache local") ? 5 : 30);
                double attempt0 = rnd.nextDouble() * 10;            // próxima tentativa depois do logout
                double window = 0;
                for (double t = attempt0; ; t += 10) {
                    reqs++;
                    boolean accepted;
                    if (mode.startsWith("sessão (store)")) { lookups++; accepted = false; }
                    else if (mode.contains("cache local")) { accepted = t < 5 - cacheAge; if (!accepted) lookups++; }
                    else if (mode.contains("lista")) { lookups++; accepted = false; }
                    else if (mode.contains("versão")) { accepted = t < 30 - cacheAge; lookups += 1.0 / 3; }
                    else accepted = t < issued + ttl;
                    if (!accepted) { window = t; break; }
                }
                sum += window;
                max = Math.max(max, window);
            }
            System.out.printf("  %-48s %12.1f s %12.1f s %18.2f%n", mode, sum / n, max, lookups / reqs);
            Checks.that(max <= (mode.contains("15 min") ? 900 : 300) + 10, "a janela nunca passa do TTL mais uma tentativa");
            avg[mi] = sum / n;
            perReq[mi++] = lookups / reqs;
        }
        Checks.equal(avg[0], avg[4], "a lista de revogação fecha a janela igual à sessão");
        Checks.equal(1.0, perReq[0], "a sessão consulta o store em toda requisição");
        Checks.equal(0.0, perReq[2], "o JWT sem revogação não consulta nada");
        Checks.that(avg[0] < avg[1] && avg[1] < avg[5] && avg[5] < avg[3] && avg[3] < avg[2],
                "a janela cresce com o quanto se confia em estado local");
        System.out.println("  janela = do logout até a primeira tentativa recusada (tentativas a cada 10 s; por isso a sessão mostra ~5 s)");
        System.out.println("  » O JWT sem revogação vale até o exp: com 15 min, a credencial roubada funciona em média 7,5 min.");
        System.out.println("  » A lista de revogação fecha a janela, mas volta a consultar algo a cada requisição: é uma sessão com mais passos.");
        System.out.println("  » A versão do usuário no token, conferida com um cache de 30 s, fica no meio: janela curta e poucas consultas.");
    }

    /** Access token curto + refresh token guardado no servidor. */
    static void scenario4_refreshTokens() {
        title("Cenário 4 — Refresh token: um usuário ativo, 1 requisição por segundo, durante 1 hora");
        System.out.printf("  %-38s %18s %22s%n", "", "consultas ao store", "janela de revogação");
        System.out.printf("  %-38s %18s %22s%n", "sessão", fmt(3600), "~0 s");
        for (int ttl : new int[]{60, 300, 900, 3600}) {
            System.out.printf("  %-38s %18s %22s%n", "JWT de " + human(ttl) + " + refresh token", fmt(3600 / ttl), "até " + human(ttl));
        }
        System.out.println("  » O refresh token é uma sessão de verdade (no store, revogável), usada só a cada renovação.");
        System.out.println("  » O TTL do access token é o botão: menor = revogação mais rápida e mais idas ao store.");
    }

    /** Trocar a chave de assinatura sem derrubar ninguém. */
    static void scenario5_keyRotation() {
        title("Cenário 5 — Rotação de chave: 20 serviços buscam o JWKS a cada 10 min; tokens de 5 min; 50 req/s por 2 h");
        byte[] a = newKey(), b = newKey();
        String[] modes = {"troca seca (assina B e tira A do JWKS em t=1h)", "assina B em t=1h, mas mantém A no JWKS",
                "publica B em t=1h, assina B em t=1h20, tira A em t=1h40"};
        System.out.printf("  %-58s %12s %14s %12s%n", "", "kid desconh.", "assinatura ok", "falhas");
        int[] failsBy = new int[modes.length];
        int mi = 0;
        for (String mode : modes) {
            Random rnd = new Random(5);
            int services = 20;
            double[] phase = new double[services];
            for (int s = 0; s < services; s++) phase[s] = rnd.nextDouble() * 600;
            int unknown = 0, fails = 0, total = 0;
            long rotate = 3600;
            long signB = mode.startsWith("publica") ? rotate + 1200 : rotate;
            long removeA = mode.startsWith("troca") ? rotate : mode.startsWith("publica") ? rotate + 2400 : Long.MAX_VALUE;
            for (int i = 0; i < 50 * 7200; i++) {
                double now = i / 50.0;
                double issued = now - rnd.nextDouble() * 300;
                boolean usesB = issued >= signB;
                String token = Jwt.sign(usesB ? "B" : "A", usesB ? b : a, new Jwt.Claims("u", 1, (long) issued, (long) issued, (long) issued + 300, ""));
                int s = rnd.nextInt(services);
                double lastFetch = Math.floor((now - phase[s]) / 600) * 600 + phase[s];
                Map<String, byte[]> jwks = new HashMap<>();
                if (lastFetch < removeA) jwks.put("A", a);
                if (lastFetch >= rotate) jwks.put("B", b);
                Jwt.Check c = Jwt.verify(token, jwks, (long) now, 0);
                total++;
                if (c == Jwt.Check.UNKNOWN_KID) unknown++;
                if (c != Jwt.Check.OK) fails++;
            }
            System.out.printf("  %-58s %12s %14s %12s%n", mode, fmt(unknown), fmt(total - fails), fmt(fails));
            Checks.equal(fails, unknown, "toda falha da rotação é kid desconhecido");
            Checks.equal(50 * 7200, total, "50 req/s por 2 h");
            failsBy[mi++] = fails;
        }
        Checks.equal(0, failsBy[2], "publicar antes de assinar e tirar depois não derruba ninguém");
        Checks.that(failsBy[1] < failsBy[0], "manter A no JWKS evita parte das falhas");
        System.out.println("  » Os serviços só veem a chave nova quando buscam o JWKS de novo: até 10 min depois.");
        System.out.println("  » Ordem segura: publicar a chave nova, esperar todos buscarem, começar a assinar com ela,");
        System.out.println("    e só tirar a antiga quando o último token assinado com ela vencer (e todos buscarem de novo).");
    }

    /** O token viaja em toda requisição, e em toda chamada interna. */
    static void scenario6_tokenSize() {
        title("Cenário 6 — Tamanho: o que viaja em cada requisição");
        byte[] key = newKey();
        SessionStore st = new SessionStore(6);
        String sid = st.create("u1", 0);
        String small = Jwt.sign("k1", key, new Jwt.Claims("user-123456", 3, 1_700_000_000L, 1_700_000_000L, 1_700_000_300L, ""));
        StringBuilder roles = new StringBuilder();
        for (int i = 0; i < 20; i++) roles.append(i == 0 ? "" : ",").append("papel-").append(i);
        String mid = Jwt.sign("k1", key, new Jwt.Claims("user-123456", 3, 1_700_000_000L, 1_700_000_000L, 1_700_000_300L, roles.toString()));
        StringBuilder perms = new StringBuilder();
        for (int i = 0; i < 200; i++) perms.append(i == 0 ? "" : ",").append("pedidos:ler:loja-").append(i);
        String big = Jwt.sign("k1", key, new Jwt.Claims("user-123456", 3, 1_700_000_000L, 1_700_000_000L, 1_700_000_300L, perms.toString()));
        System.out.printf("  %-40s %10s %26s%n", "", "bytes", "100 mil req/s × 6 chamadas");
        Object[][] rows = {{"cookie de sessão (sid=…)", ("sid=" + sid).length()}, {"JWT mínimo (sub, ver, iat, nbf, exp)", small.length()},
                {"JWT com 20 papéis", mid.length()}, {"JWT com 200 permissões", big.length()}};
        Checks.equal(43, sid.length(), "id de sessão: 32 bytes em base64url");
        Checks.that(small.length() < mid.length() && mid.length() < big.length(), "o JWT cresce com as claims");
        Checks.that(("sid=" + sid).length() < small.length(), "o cookie é menor que o menor JWT");
        for (Object[] r : rows) {
            int bytes = (Integer) r[1];
            System.out.printf("  %-40s %10s %22.1f MB/s%n", r[0], fmt(bytes), bytes * 600_000.0 / 1e6);
        }
        System.out.println("  » Um JWT mínimo é ~4× o cookie de sessão; com permissões dentro, passa de vários KB.");
        System.out.println("  » Muitos proxies e servidores limitam cabeçalhos a ~8 KB (valor padrão comum): permissões não cabem no token.");
        System.out.printf("  (base64url: %s caracteres de assinatura; o corpo é legível por qualquer um — assinado não é cifrado)%n",
                fmt(small.substring(small.lastIndexOf('.') + 1).length()));
    }

    /** Uma requisição atravessa 6 serviços: quem confere o token? */
    static void scenario7_gatewayOrServices(double jwtVerifyUs) {
        title("Cenário 7 — Quem valida? Uma requisição passa por 6 serviços em série (10 mil requisições)");
        SessionStore idp = new SessionStore(7);
        int n = 10_000, hops = 6;
        double[] introspect = new double[n];
        for (int i = 0; i < n; i++) {
            double[] l = {0};
            for (int h = 0; h < hops; h++) l[0] += idp.latencyMs();
            introspect[i] = l[0];
            Checks.that(l[0] >= hops * 0.3, "cada salto paga ao menos a latência de base do IdP");
        }
        System.out.printf("  %-48s %16s %12s %12s%n", "", "consultas/req", "+p50", "+p99");
        System.out.printf("  %-48s %16d %10.3f ms %10.3f ms%n", "só o gateway valida (o resto confia na rede)", 0, jwtVerifyUs / 1000, jwtVerifyUs / 1000);
        System.out.printf("  %-48s %16d %10.3f ms %10.3f ms%n", "cada serviço valida o JWT localmente*", 0, hops * jwtVerifyUs / 1000, hops * jwtVerifyUs / 1000);
        System.out.printf("  %-48s %16d %10.2f ms %10.2f ms%n", "cada serviço pergunta ao IdP (introspecção)", hops, pct(introspect, 50), pct(introspect, 99));
        System.out.println("  * custo de CPU = premissa do cenário 1; a latência do IdP usa o modelo do store");
        System.out.println("  » Validar só na borda é barato, mas um serviço interno alcançado por outro caminho aceita qualquer coisa.");
        System.out.println("  » Validar o JWT em cada serviço custa microssegundos; perguntar ao IdP em cada salto soma a cauda 6 vezes.");
    }

    /** Emissor e validador não concordam sobre a hora. */
    static void scenario8_clocks() {
        title("Cenário 8 — Relógios: o relógio de cada validador erra com desvio-padrão de 20 s; tokens de 5 min");
        byte[] key = newKey();
        Map<String, byte[]> keys = Map.of("k1", key);
        System.out.printf("  %-26s %28s %34s%n", "tolerância (leeway)", "token novo recusado (nbf)", "aceito depois do exp (máx.)");
        int prevRejected = Integer.MAX_VALUE;
        double lateAtZero = Double.NaN;
        for (int leeway : new int[]{0, 30, 60, 120}) {
            Random rnd = new Random(8);
            int rejectedNew = 0, n = 50_000;
            double maxLate = 0;
            for (int i = 0; i < n; i++) {
                long t = 1_700_000_000L;
                String tok = Jwt.sign("k1", key, new Jwt.Claims("u", 1, t, t, t + 300, ""));
                double skew = rnd.nextGaussian() * 20;
                long validatorNow = Math.round(t + skew + rnd.nextDouble() * 2);    // usado 0 a 2 s depois de emitido
                if (Jwt.verify(tok, keys, validatorNow, leeway) == Jwt.Check.NOT_YET_VALID) rejectedNew++;
                double late = leeway - skew;                                       // quanto além do exp real ainda passa
                maxLate = Math.max(maxLate, late);
            }
            System.out.printf("  %-26s %22.2f%% %30.0f s%n", leeway + " s", 100.0 * rejectedNew / n, maxLate);
            Checks.that(rejectedNew <= prevRejected, "mais tolerância, menos token novo recusado");
            prevRejected = rejectedNew;
            if (leeway == 0) lateAtZero = maxLate;
            Checks.that(Math.abs(maxLate - lateAtZero - leeway) < 1e-9, "a tolerância soma direto no aceite depois do exp");
        }
        System.out.println("  » Sem tolerância, um validador com o relógio atrasado vê o nbf no futuro e recusa tokens recém-emitidos.");
        System.out.println("  » A tolerância resolve, ao custo de aceitar o token por mais tempo depois do exp.");
        System.out.println("  » 20 s de erro é uma frota mal sincronizada: com NTP funcionando, o erro costuma ficar bem abaixo de 1 s.");
    }

    // ---------- helpers ----------

    static byte[] newKey() {
        byte[] k = new byte[32];
        KEYS.nextBytes(k);
        return k;
    }

    static double pct(double[] v, double p) {
        double[] c = v.clone();
        Arrays.sort(c);
        return c[Math.min(c.length - 1, (int) Math.ceil(p / 100 * c.length) - 1)];
    }

    static String human(int sec) {
        return sec >= 3600 ? sec / 3600 + " h" : sec >= 60 ? sec / 60 + " min" : sec + " s";
    }

    static String fmt(long v) {
        return String.format("%,d", v);
    }
}
