package seguranca.jwks;

import seguranca.common.Checks;
import seguranca.common.Console;
import seguranca.jwks.after.JwksCache;
import seguranca.jwks.after.JwksCache.StalePolicy;
import seguranca.jwks.after.JwtVerifier;
import seguranca.jwks.after.TokenIssuer;
import seguranca.jwks.before.HeaderTrustingVerifier;
import seguranca.jwks.support.Json;
import seguranca.jwks.support.JwksEndpoint;
import seguranca.jwks.support.Jws;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 07 · JWT assimétrico com JWKS: ES256 com java.security, o kid escolhendo a chave, cache com TTL, rotação em fases e
 * o JWKS fora do ar. As chaves e as assinaturas mudam a cada execução; a saída mostra só o que não muda.
 */
public final class JwksDemo {

    private static final Instant T0 = Instant.parse("2026-01-01T12:00:00Z");
    private static final String ISS = "https://idp.example";
    private static final String AUD = "api-pedidos";
    private static final Duration LIFETIME = Duration.ofMinutes(15);
    private static final Duration PROPAGATION = Duration.ofMinutes(5);
    private static final Duration TTL = Duration.ofMinutes(10);
    private static final Duration COOLDOWN = Duration.ofMinutes(1);
    private static final Duration MAX_STALE = Duration.ofHours(1);

    private JwksDemo() {
    }

    public static void main(String[] args) {
        headerTrustingVerifier();
        algorithmFixedByVerifier();
        unknownKid();
        rotation();
        jwksDown();
        Console.title("Concluído: todas as conferências passaram");
    }

    // ---------------------------------------------------------------- cenários

    static void headerTrustingVerifier() {
        Console.title("Cenário 1 — Antes: o cabeçalho do token escolhe o algoritmo");
        var issuer = issuerWith("k1");
        String publicJwk = Json.write(issuer.publicJwk("k1"));
        var before = new HeaderTrustingVerifier(publicJwk);

        String legit = issuer.sign("ana", AUD, T0, LIFETIME);
        String none = forgeNone("admin");
        String hs256 = forgeHs256("admin", publicJwk);
        String tampered = withClaims(legit, claims("admin", T0.plus(LIFETIME)));

        Console.say("token legítimo (ES256, kid k1, sub ana)       → aceito? %s", before.verify(legit));
        Console.say("alg=none, sub admin, sem assinatura            → aceito? %s", before.verify(none));
        Console.say("alg=HS256, sub admin, HMAC com a chave pública → aceito? %s", before.verify(hs256));
        Console.say("ES256 com o sub trocado para admin             → aceito? %s", before.verify(tampered));
        Checks.that(before.verify(legit), "antes: o token legítimo passa");
        Checks.that(before.verify(none), "antes: alg=none passa sem assinatura nenhuma");
        Checks.that(before.verify(hs256), "antes: HS256 assinado com a chave pública passa");
        Checks.that(!before.verify(tampered), "antes: a assinatura ES256 ainda pega o payload trocado");
    }

    static void algorithmFixedByVerifier() {
        Console.title("Cenário 2 — Depois: o verificador fixa ES256 e busca a chave pelo kid");
        var issuer = issuerWith("k1");
        var endpoint = new JwksEndpoint(PROPAGATION);
        endpoint.publish(issuer.publicJwks("k1"), T0.minus(Duration.ofHours(1)));
        var verifier = new JwtVerifier(cache(endpoint, COOLDOWN, StalePolicy.FAIL_CLOSED), ISS, AUD);
        String publicJwk = Json.write(issuer.publicJwk("k1"));

        String legit = issuer.sign("ana", AUD, T0, LIFETIME);
        Map<String, Object> ok = verifier.verify(legit, T0);
        Console.say("token legítimo → aceito, sub %s", ok.get("sub"));
        Checks.equal("ana", ok.get("sub"), "depois: o token legítimo passa com as claims dele");

        var attacker = issuerWith("k1");                       // outro par, mesmo kid
        String noKid = withHeader(legit, Map.of("alg", "ES256", "typ", "JWT"));
        expect(verifier, "alg=none", forgeNone("admin"), T0, "alg none não é aceito: só ES256");
        expect(verifier, "alg=HS256 com a chave pública", forgeHs256("admin", publicJwk), T0, "alg HS256 não é aceito: só ES256");
        expect(verifier, "sub trocado para admin", withClaims(legit, claims("admin", T0.plus(LIFETIME))), T0, "assinatura inválida");
        expect(verifier, "assinado por outra chave com kid k1", attacker.sign("admin", AUD, T0, LIFETIME), T0, "assinatura inválida");
        expect(verifier, "sem kid", noKid, T0, "token sem kid");
        expect(verifier, "token de outra API", issuer.sign("ana", "api-relatorios", T0, LIFETIME), T0, "aud não é esta API");
        expect(verifier, "16 min depois", legit, T0.plus(Duration.ofMinutes(16)), "token expirado");
    }

    static void unknownKid() {
        Console.title("Cenário 3 — kid desconhecido: buscar de novo, mas não a cada token");
        var issuer = issuerWith("k1");
        issuer.addKey("k2");
        var endpoint = new JwksEndpoint(PROPAGATION);
        endpoint.publish(issuer.publicJwks("k1"), T0.minus(Duration.ofHours(1)));
        var verifier = new JwtVerifier(cache(endpoint, COOLDOWN, StalePolicy.FAIL_CLOSED), ISS, AUD);
        verifier.verify(issuer.sign("ana", AUD, T0, LIFETIME), T0);               // primeira busca, em T0
        endpoint.publish(issuer.publicJwks("k1", "k2"), T0);                     // visível em T0 + 5 min
        issuer.activate("k2");
        int before = endpoint.fetches();
        Instant t6 = T0.plus(Duration.ofMinutes(6));
        Map<String, Object> c = verifier.verify(issuer.sign("bia", AUD, t6, LIFETIME), t6);
        Console.say("t+6 min, token com kid k2 (publicado em t+0) → aceito, sub %s, depois de %d busca nova",
                c.get("sub"), endpoint.fetches() - before);
        Checks.equal("bia", c.get("sub"), "kid novo, já publicado, é aceito antes do TTL vencer");
        Checks.equal(1, endpoint.fetches() - before, "o kid desconhecido custou uma busca");

        int noCooldown = flood(Duration.ZERO);
        int withCooldown = flood(COOLDOWN);
        Console.say("1000 tokens com kid inventado em 50 s: %d buscas ao JWKS sem intervalo mínimo, %d com 1 min",
                noCooldown, withCooldown);
        Checks.equal(1000, noCooldown, "sem intervalo, cada kid inventado vira uma busca");
        Checks.equal(1, withCooldown, "com intervalo de 1 min, a rajada custa uma busca");
    }

    static void rotation() {
        Console.title("Cenário 4 — Rotação de k1 para k2 em t+20 min (um token por minuto, 90 min)");
        Console.say("CDN: 5 min para o JWKS novo aparecer · cache do verificador: 10 min · token: 15 min");
        Console.say("A busca o JWKS ao ver um kid novo (no máximo 1 vez por min); B busca no máximo a cada 10 min");
        Console.say("%-52s %-9s %s", "recusados (novos / antigos)", "A", "B");
        int[] dry = rotate(Plan.DRY);
        int[] signOnly = rotate(Plan.SIGN_KEEP_OLD);
        int[] cdnOnly = rotate(Plan.PHASED_CDN_ONLY);
        int[] phased = rotate(Plan.PHASED);
        row("troca seca: assina k2 e publica só k2 em t+20", dry);
        row("assina k2 em t+20 e publica k1+k2 junto", signOnly);
        row("em fases, assina k2 em t+25 (espera só o CDN)", cdnOnly);
        row("em fases, assina k2 em t+35 (CDN e cache)", phased);
        Console.say("em fases: publica k1+k2 em t+20 e tira k1 15 min depois de assinar com k2");
        Checks.that(dry[0] > 0 && dry[1] > 0 && dry[2] > dry[0],
                "troca seca: A recusa novos (k2 ainda não chegou) e antigos (k1 já saiu); B, que busca menos, recusa mais novos");
        Checks.that(signOnly[0] > 0 && signOnly[1] == 0 && signOnly[2] > 0 && signOnly[3] == 0,
                "manter k1 salva os antigos, mas k2 ainda não chegou");
        Checks.that(cdnOnly[0] == 0 && cdnOnly[1] == 0 && cdnOnly[2] > 0 && cdnOnly[3] == 0,
                "esperar só o CDN basta para A, que busca o kid novo, mas não para B");
        Checks.that(phased[0] == 0 && phased[1] == 0 && phased[2] == 0 && phased[3] == 0,
                "publicar antes, esperar CDN e cache e aposentar depois não recusa ninguém");
    }

    private static void row(String plan, int[] r) {
        Console.say("%-52s %-9s %s", plan, r[0] + " / " + r[1], r[2] + " / " + r[3]);
    }

    static void jwksDown() {
        Console.title("Cenário 5 — JWKS fora do ar de t+5 a t+95 min (cache de 10 min)");
        var issuer = issuerWith("k1");
        var endpoint = new JwksEndpoint(Duration.ZERO);
        endpoint.publish(issuer.publicJwks("k1"), T0.minus(Duration.ofHours(1)));
        endpoint.down(T0.plus(Duration.ofMinutes(5)), T0.plus(Duration.ofMinutes(95)));
        var closed = new JwtVerifier(cache(endpoint, COOLDOWN, StalePolicy.FAIL_CLOSED), ISS, AUD);
        var stale = new JwtVerifier(cache(endpoint, COOLDOWN, StalePolicy.SERVE_STALE), ISS, AUD);
        closed.verify(issuer.sign("ana", AUD, T0, LIFETIME), T0);
        stale.verify(issuer.sign("ana", AUD, T0, LIFETIME), T0);

        var attacker = issuerWith("k9");
        String[][] cases = {
                {"30", "k1", "recusado: JWKS vencido e emissor fora do ar", "aceito"},
                {"30", "k9", "recusado: JWKS vencido e emissor fora do ar", "recusado: kid desconhecido: k9"},
                {"80", "k1", "recusado: JWKS vencido e emissor fora do ar",
                        "recusado: JWKS vencido e emissor fora do ar"},
                {"100", "k1", "aceito", "aceito"},
        };
        for (String[] c : cases) {
            Instant at = T0.plus(Duration.ofMinutes(Long.parseLong(c[0])));
            String token = (c[1].equals("k1") ? issuer : attacker).sign("ana", AUD, at, LIFETIME);
            String a = outcome(closed, token, at);
            String b = outcome(stale, token, at);
            Console.say("t+%-3s min, kid %s · falha fechada         → %s", c[0], c[1], a);
            Console.say("%-17s · cache vencido até 1 h → %s", "", b);
            Checks.equal(c[2], a, "falha fechada em t+" + c[0] + " com " + c[1]);
            Checks.equal(c[3], b, "cache vencido em t+" + c[0] + " com " + c[1]);
        }
    }

    // ---------------------------------------------------------------- rotação simulada

    enum Plan { DRY, SIGN_KEEP_OLD, PHASED_CDN_ONLY, PHASED }

    /**
     * Um token por minuto, conferido na hora e de novo 10 min depois (ainda válido), por dois verificadores: A busca o
     * JWKS ao ver um kid novo (intervalo de 1 min), B no máximo a cada 10 min. Devolve {A novos, A antigos, B novos,
     * B antigos} recusados.
     */
    private static int[] rotate(Plan plan) {
        var issuer = issuerWith("k1");
        issuer.addKey("k2");
        var endpoint = new JwksEndpoint(PROPAGATION);
        endpoint.publish(issuer.publicJwks("k1"), T0.minus(Duration.ofHours(1)));
        var a = new JwtVerifier(cache(endpoint, COOLDOWN, StalePolicy.FAIL_CLOSED), ISS, AUD);
        var b = new JwtVerifier(cache(endpoint, TTL, StalePolicy.FAIL_CLOSED), ISS, AUD);
        int signAt = switch (plan) {
            case DRY, SIGN_KEEP_OLD -> 20;
            case PHASED_CDN_ONLY -> 25;                    // 20 + CDN 5
            case PHASED -> 35;                             // 20 + CDN 5 + cache 10
        };
        List<String> tokens = new ArrayList<>();
        int[] rejected = new int[4];
        for (int m = 0; m < 90; m++) {
            Instant now = T0.plus(Duration.ofMinutes(m));
            if (plan == Plan.DRY && m == 20) endpoint.publish(issuer.publicJwks("k2"), now);
            if (plan != Plan.DRY && m == 20) endpoint.publish(issuer.publicJwks("k1", "k2"), now);
            if (m == signAt) issuer.activate("k2");
            boolean phased = plan == Plan.PHASED || plan == Plan.PHASED_CDN_ONLY;
            if (phased && m == signAt + LIFETIME.toMinutes()) endpoint.publish(issuer.publicJwks("k2"), now);
            tokens.add(issuer.sign("u" + m, AUD, now, LIFETIME));
            JwtVerifier[] vs = {a, b};
            for (int v = 0; v < 2; v++) {
                if (!outcome(vs[v], tokens.get(m), now).equals("aceito")) rejected[2 * v]++;
                if (m >= 10 && !outcome(vs[v], tokens.get(m - 10), now).equals("aceito")) rejected[2 * v + 1]++;
            }
        }
        return rejected;
    }

    private static int flood(Duration cooldown) {
        var issuer = issuerWith("k1");
        var endpoint = new JwksEndpoint(Duration.ZERO);
        endpoint.publish(issuer.publicJwks("k1"), T0.minus(Duration.ofHours(1)));
        var verifier = new JwtVerifier(cache(endpoint, cooldown, StalePolicy.FAIL_CLOSED), ISS, AUD);
        verifier.verify(issuer.sign("ana", AUD, T0, LIFETIME), T0);
        int start = endpoint.fetches(), rejected = 0;
        var attacker = issuerWith("k1");
        for (int i = 0; i < 1000; i++) {
            Instant at = T0.plus(Duration.ofMinutes(2)).plusMillis(i * 50L);  // 1000 tokens em 50 s
            attacker.addKey(String.format("k-x%04d", i));
            attacker.activate(String.format("k-x%04d", i));
            if (outcome(verifier, attacker.sign("admin", AUD, at, LIFETIME), at).startsWith("recusado: kid desconhecido")) rejected++;
        }
        Checks.equal(1000, rejected, "todo kid inventado é recusado");
        return endpoint.fetches() - start;
    }

    // ---------------------------------------------------------------- tokens forjados e apoio

    private static TokenIssuer issuerWith(String kid) {
        var issuer = new TokenIssuer(ISS);
        issuer.addKey(kid);
        issuer.activate(kid);
        return issuer;
    }

    private static JwksCache cache(JwksEndpoint endpoint, Duration cooldown, StalePolicy policy) {
        return new JwksCache(endpoint, TTL, cooldown, policy, MAX_STALE);
    }

    private static Map<String, Object> claims(String sub, Instant exp) {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("iss", ISS);
        c.put("aud", AUD);
        c.put("sub", sub);
        c.put("exp", exp.getEpochSecond());
        return c;
    }

    private static String forgeNone(String sub) {
        return Jws.encode(Map.of("alg", "none", "typ", "JWT"), claims(sub, T0.plus(LIFETIME)), input -> new byte[0]);
    }

    /** O ataque de confusão de algoritmo: o JWK público, que qualquer um baixa, usado como segredo do HMAC. */
    private static String forgeHs256(String sub, String publicJwkJson) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "HS256");
        header.put("kid", "k1");
        header.put("typ", "JWT");
        return Jws.encode(header, claims(sub, T0.plus(LIFETIME)), input -> {
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(publicJwkJson.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
                return mac.doFinal(input);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        });
    }

    /** Mesmo cabeçalho e assinatura; só o payload troca. */
    private static String withClaims(String token, Map<String, Object> claims) {
        String[] p = token.split("\\.");
        return p[0] + "." + Jws.b64(Json.write(claims).getBytes(StandardCharsets.UTF_8)) + "." + p[2];
    }

    private static String withHeader(String token, Map<String, Object> header) {
        String[] p = token.split("\\.");
        return Jws.b64(Json.write(header).getBytes(StandardCharsets.UTF_8)) + "." + p[1] + "." + p[2];
    }

    private static String outcome(JwtVerifier verifier, String token, Instant now) {
        try {
            verifier.verify(token, now);
            return "aceito";
        } catch (IllegalArgumentException e) {
            return "recusado: " + e.getMessage();
        }
    }

    private static void expect(JwtVerifier verifier, String what, String token, Instant now, String reason) {
        String got = outcome(verifier, token, now);
        Console.say("%s → %s", what, got);
        Checks.equal("recusado: " + reason, got, "depois: " + what);
    }
}
