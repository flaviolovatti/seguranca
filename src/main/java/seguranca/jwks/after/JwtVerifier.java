package seguranca.jwks.after;

import seguranca.jwks.support.Jws;
import seguranca.jwks.support.Jwk;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.time.Instant;
import java.util.Map;

/**
 * O verificador: o algoritmo é decidido aqui, não pelo token. O {@code kid} só escolhe qual chave pública do JWKS
 * usar, e a chave precisa ser de ES256. Depois da assinatura, iss, aud e exp.
 */
public final class JwtVerifier {

    private final JwksCache cache;
    private final String issuer;
    private final String audience;

    public JwtVerifier(JwksCache cache, String issuer, String audience) {
        this.cache = cache;
        this.issuer = issuer;
        this.audience = audience;
    }

    // <region after-verify>
    public Map<String, Object> verify(String token, Instant now) {
        Jws.Parts p = Jws.parse(token);
        Object alg = p.header().get("alg");
        if (!"ES256".equals(alg)) {
            throw new IllegalArgumentException("alg " + alg + " não é aceito: só ES256");
        }
        if (!(p.header().get("kid") instanceof String kid)) {
            throw new IllegalArgumentException("token sem kid");
        }
        Map<String, Object> jwk = cache.jwk(kid, now);
        if (!"ES256".equals(jwk.get("alg"))) {
            throw new IllegalArgumentException("a chave " + kid + " não é de ES256");
        }
        if (!signatureOk(p, jwk)) {
            throw new IllegalArgumentException("assinatura inválida");
        }
        Map<String, Object> c = p.claims();
        if (!issuer.equals(c.get("iss"))) throw new IllegalArgumentException("iss inesperado");
        if (!audience.equals(c.get("aud"))) throw new IllegalArgumentException("aud não é esta API");
        if (!(c.get("exp") instanceof Long exp) || now.getEpochSecond() >= exp) {
            throw new IllegalArgumentException("token expirado");
        }
        return c;
    }
    // </region>

    private static boolean signatureOk(Jws.Parts p, Map<String, Object> jwk) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initVerify(Jwk.toKey(jwk));
            s.update(p.signingInput().getBytes(StandardCharsets.US_ASCII));
            return s.verify(p.signature());
        } catch (GeneralSecurityException e) {
            return false;
        }
    }
}
