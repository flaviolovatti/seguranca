package seguranca.tokens.after;

import java.time.Instant;

/** Validação mínima de claims de um ID token OIDC. A verificação de assinatura é pré-requisito, fora desta demo. */
public final class IdTokenValidator {

    public record Claims(String iss, String aud, Instant exp, String nonce) {
    }

    private IdTokenValidator() {
    }

    // <region after-claims>
    public static void validate(Claims c, String expectedIss, String expectedAud,
                                String expectedNonce, Instant now) {
        if (!expectedIss.equals(c.iss())) {
            throw new IllegalArgumentException("iss inesperado");
        }
        if (!expectedAud.equals(c.aud())) {
            throw new IllegalArgumentException("aud não é este cliente");
        }
        if (!now.isBefore(c.exp())) {
            throw new IllegalArgumentException("id_token expirado");
        }
        if (!expectedNonce.equals(c.nonce())) {
            throw new IllegalArgumentException("nonce não confere: replay");
        }
    }
    // </region>
}
