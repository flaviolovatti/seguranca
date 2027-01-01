package seguranca.tokens;

import seguranca.common.Checks;
import seguranca.common.Console;
import seguranca.tokens.after.DpopProofChecker;
import seguranca.tokens.after.IdTokenValidator;
import seguranca.tokens.after.RefreshTokenService;
import seguranca.tokens.before.LongLivedRefreshToken;

import java.time.Duration;
import java.time.Instant;

/** 02 · OIDC e ciclo de vida de tokens: rotação com detecção de reuso, claims e anti-replay de DPoP. */
public final class TokensDemo {

    private static final Instant NOW = Instant.parse("2026-01-01T12:00:00Z");
    private static final String ISS = "https://idp.example";
    private static final String AUD = "client-1";

    private TokensDemo() {
    }

    public static void main(String[] args) {
        staticTokenIsReplayable();
        rotationInvalidatesOldToken();
        reuseRevokesFamily();
        differentKeyCannotRotate();
        idTokenClaims();
        dpopReplayAndWindow();
        Console.title("Concluído: todas as conferências passaram");
    }

    static void staticTokenIsReplayable() {
        Console.title("Cenário 1 — Antes: refresh token estático. Quem roubar, usa para sempre");
        var before = new LongLivedRefreshToken();
        String rt = before.issue();
        Console.say("cliente legítimo renova → %s", before.refresh(rt));
        Console.say("atacante com a mesma cópia renova → %s", before.refresh(rt));
        Checks.that(before.refresh(rt), "token estático continua válido depois de usado");
    }

    static void rotationInvalidatesOldToken() {
        Console.title("Cenário 2 — Depois: cada uso troca o refresh token");
        var s = new RefreshTokenService();
        var t1 = s.issue("key-A");
        var t2 = s.rotate(t1.refreshToken(), "key-A");
        Console.say("token antigo ativo?  %s", s.isActive(t1.refreshToken()));
        Console.say("token novo ativo?    %s", s.isActive(t2.refreshToken()));
        Console.say("mesma família?       %s", t1.familyId().equals(t2.familyId()));
        Checks.that(!s.isActive(t1.refreshToken()), "o token rotacionado não pode mais valer");
        Checks.that(s.isActive(t2.refreshToken()), "o token novo deve valer");
        Checks.equal(t1.familyId(), t2.familyId(), "rotação mantém a família");
    }

    static void reuseRevokesFamily() {
        Console.title("Cenário 3 — Reuso do token antigo revoga a família inteira");
        var s = new RefreshTokenService();
        var t1 = s.issue("key-A");
        var t2 = s.rotate(t1.refreshToken(), "key-A");              // cliente legítimo
        try {
            s.rotate(t1.refreshToken(), "key-A");                    // atacante reusa o antigo
            Checks.that(false, "o reuso deveria ser detectado");
        } catch (RefreshTokenService.ReuseDetectedException e) {
            Console.say("reuso → %s", e.getMessage());
        }
        boolean clientStillValid = s.isActive(t2.refreshToken());
        Console.say("token do cliente legítimo ainda ativo? %s", clientStillValid);
        Checks.that(!clientStillValid, "a família inteira deve morrer, inclusive o token do cliente");
    }

    static void differentKeyCannotRotate() {
        Console.title("Cenário 4 — Token preso à chave (DPoP): outra chave não rotaciona");
        var s = new RefreshTokenService();
        var t1 = s.issue("key-A");
        boolean rejected = false;
        try {
            s.rotate(t1.refreshToken(), "key-B");
        } catch (RefreshTokenService.InvalidTokenException e) {
            rejected = true;
            Console.say("key-B apresenta o token → %s", e.getMessage());
        }
        Checks.that(rejected, "chave diferente deve ser rejeitada");
        Checks.that(s.isActive(t1.refreshToken()), "a rejeição não pode consumir o token");
    }

    static void idTokenClaims() {
        Console.title("Cenário 5 — ID token: iss, aud, exp e nonce são checados");
        var ok = new IdTokenValidator.Claims(ISS, AUD, NOW.plusSeconds(300), "n-1");
        IdTokenValidator.validate(ok, ISS, AUD, "n-1", NOW);
        Console.say("token válido → aceito");

        expectRejection("nonce diferente (replay)",
                () -> IdTokenValidator.validate(new IdTokenValidator.Claims(ISS, AUD, NOW.plusSeconds(300), "n-X"),
                        ISS, AUD, "n-1", NOW));
        expectRejection("token expirado",
                () -> IdTokenValidator.validate(new IdTokenValidator.Claims(ISS, AUD, NOW.minusSeconds(1), "n-1"),
                        ISS, AUD, "n-1", NOW));
        expectRejection("aud de outro cliente",
                () -> IdTokenValidator.validate(new IdTokenValidator.Claims(ISS, "other", NOW.plusSeconds(300), "n-1"),
                        ISS, AUD, "n-1", NOW));
    }

    static void dpopReplayAndWindow() {
        Console.title("Cenário 6 — DPoP: prova repetida e prova velha são rejeitadas");
        var checker = new DpopProofChecker(Duration.ofSeconds(60));
        checker.check("jti-1", NOW, NOW);
        Console.say("primeira prova (jti-1) → aceita");
        expectRejection("mesmo jti de novo (replay)", () -> checker.check("jti-1", NOW, NOW));
        expectRejection("prova emitida há 120 s, janela de 60 s",
                () -> checker.check("jti-2", NOW.minusSeconds(120), NOW));
    }

    private static void expectRejection(String what, Runnable action) {
        try {
            action.run();
            Checks.that(false, "deveria rejeitar: " + what);
        } catch (IllegalArgumentException e) {
            Console.say("%s → rejeitado: %s", what, e.getMessage());
        }
    }
}
