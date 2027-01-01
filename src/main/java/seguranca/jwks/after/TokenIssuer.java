package seguranca.jwks.after;

import seguranca.jwks.support.Jwk;
import seguranca.jwks.support.Jws;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * O emissor: guarda pares de chaves EC P-256 por {@code kid} e assina com a chave ativa (ES256). Só a chave pública
 * sai daqui, pelo JWKS; a privada nunca deixa o emissor.
 */
public final class TokenIssuer {

    private final String issuer;
    private final Map<String, KeyPair> keys = new LinkedHashMap<>();
    private String activeKid;

    public TokenIssuer(String issuer) {
        this.issuer = issuer;
    }

    /** Gera um par novo. Ele ainda não assina nada: primeiro é publicado, depois ativado. */
    public void addKey(String kid) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            keys.put(kid, g.generateKeyPair());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public void activate(String kid) {
        if (!keys.containsKey(kid)) throw new IllegalArgumentException("kid sem par: " + kid);
        activeKid = kid;
    }

    public String activeKid() {
        return activeKid;
    }

    public Map<String, Object> publicJwk(String kid) {
        return Jwk.of(kid, (ECPublicKey) keys.get(kid).getPublic());
    }

    public List<Map<String, Object>> publicJwks(String... kids) {
        return Arrays.stream(kids).map(this::publicJwk).toList();
    }

    // <region after-sign>
    public String sign(String subject, String audience, Instant now, Duration lifetime) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "ES256");
        header.put("kid", activeKid);
        header.put("typ", "JWT");
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuer);
        claims.put("aud", audience);
        claims.put("sub", subject);
        claims.put("exp", now.plus(lifetime).getEpochSecond());
        return Jws.encode(header, claims, input -> {
            try {
                // JWS quer a assinatura como R || S, 64 bytes (RFC 7518, 3.4), não em DER
                Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
                s.initSign(keys.get(activeKid).getPrivate());
                s.update(input);
                return s.sign();
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        });
    }
    // </region>
}
