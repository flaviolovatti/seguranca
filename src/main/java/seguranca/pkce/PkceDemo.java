package seguranca.pkce;

import seguranca.common.Checks;
import seguranca.common.Console;
import seguranca.pkce.after.AuthorizationServer;
import seguranca.pkce.after.AuthorizationServer.AuthorizationRequest;
import seguranca.pkce.after.Pkce;
import seguranca.pkce.before.UnprotectedFlow;

import java.util.Map;

/** 01 · OAuth 2.1 com PKCE: o code interceptado não vale nada sem o verifier. */
public final class PkceDemo {

    private static final String CLIENT = "app-mobile";
    private static final String REDIRECT = "com.example.app:/callback";

    private PkceDemo() {
    }

    public static void main(String[] args) {
        vectorRfc7636();
        interception();
        singleUse();
        redirectUriMustMatch();
        rejectsPlainAndMissingChallenge();
        rejectsMalformedVerifier();
        Console.title("Concluído: todas as conferências passaram");
    }

    static void vectorRfc7636() {
        Console.title("Cenário 1 — Vetor oficial da RFC 7636 (Apêndice B)");
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        String challenge = Pkce.s256Challenge(verifier);
        Console.say("verifier  = %s", verifier);
        Console.say("challenge = %s", challenge);
        Checks.equal("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", challenge, "S256 do vetor da RFC");
    }

    static void interception() {
        Console.title("Cenário 2 — Antes: o code interceptado no redirect basta. Depois: não");

        Console.section("antes: authorization code sem PKCE");
        var before = new UnprotectedFlow();
        String stolen = before.authorize(CLIENT);   // o atacante lê o code na URL de redirect
        boolean attackerWins = before.exchange(stolen, CLIENT);
        Console.say("atacante troca o code interceptado por token → %s", attackerWins);
        Checks.that(attackerWins, "sem PKCE, o code interceptado deve bastar");

        Console.section("depois: com PKCE");
        var as = new AuthorizationServer(Map.of(CLIENT, REDIRECT));
        String verifier = Pkce.newVerifier();
        String code = as.authorize(new AuthorizationRequest(CLIENT, REDIRECT, Pkce.s256Challenge(verifier), "S256"));
        Console.say("verifier gerado pelo app: %d caracteres, nunca sai do dispositivo", verifier.length());
        Console.say("atacante com o code, sem verifier → %s", as.exchange(code, CLIENT, REDIRECT, Pkce.newVerifier()));
        Console.say("cliente legítimo com o verifier    → %s", as.exchange(code, CLIENT, REDIRECT, verifier));
    }

    static void singleUse() {
        Console.title("Cenário 3 — O code é de uso único");
        var as = new AuthorizationServer(Map.of(CLIENT, REDIRECT));
        String verifier = Pkce.newVerifier();
        String code = as.authorize(new AuthorizationRequest(CLIENT, REDIRECT, Pkce.s256Challenge(verifier), "S256"));
        boolean first = as.exchange(code, CLIENT, REDIRECT, verifier);
        boolean second = as.exchange(code, CLIENT, REDIRECT, verifier);
        Console.say("primeira troca → %s", first);
        Console.say("segunda troca → %s", second);
        Checks.that(first, "a primeira troca deve funcionar");
        Checks.that(!second, "o code não pode ser reusado");
    }

    static void redirectUriMustMatch() {
        Console.title("Cenário 4 — redirect_uri precisa bater exatamente");
        var as = new AuthorizationServer(Map.of(CLIENT, REDIRECT));
        var evil = new AuthorizationRequest(CLIENT, "com.evil:/callback",
                Pkce.s256Challenge(Pkce.newVerifier()), "S256");
        try {
            as.authorize(evil);
            Checks.that(false, "redirect_uri diferente deveria ser rejeitado");
        } catch (IllegalArgumentException e) {
            Console.say("rejeitado: %s", e.getMessage());
        }
    }

    static void rejectsPlainAndMissingChallenge() {
        Console.title("Cenário 5 — Método plain e ausência de challenge são rejeitados");
        var as = new AuthorizationServer(Map.of(CLIENT, REDIRECT));
        Checks.that(rejects(() -> as.authorize(new AuthorizationRequest(CLIENT, REDIRECT, "x", "plain"))),
                "plain deve ser rejeitado");
        Checks.that(rejects(() -> as.authorize(new AuthorizationRequest(CLIENT, REDIRECT, null, "S256"))),
                "challenge ausente deve ser rejeitado");
        Console.say("plain           → rejeitado");
        Console.say("sem challenge   → rejeitado");
    }

    static void rejectsMalformedVerifier() {
        Console.title("Cenário 6 — Verifier fora da RFC 7636 é rejeitado na troca");
        var as = new AuthorizationServer(Map.of(CLIENT, REDIRECT));
        String verifier = Pkce.newVerifier();
        String code = as.authorize(new AuthorizationRequest(CLIENT, REDIRECT, Pkce.s256Challenge(verifier), "S256"));
        boolean ok = as.exchange(code, CLIENT, REDIRECT, "curto");
        Console.say("verifier de 5 caracteres → %s", ok);
        Checks.that(!ok, "verifier curto deve falhar");
    }

    private static boolean rejects(Runnable r) {
        try {
            r.run();
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }
}
