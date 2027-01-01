package seguranca.jwks.support;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.LinkedHashMap;
import java.util.Map;

/** Chave pública EC P-256 no formato JWK (RFC 7517 e RFC 7518, seção 6.2): kty, crv, x e y em base64url. */
public final class Jwk {

    private Jwk() {
    }

    public static Map<String, Object> of(String kid, ECPublicKey key) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kty", "EC");
        m.put("crv", "P-256");
        m.put("kid", kid);
        m.put("alg", "ES256");
        m.put("use", "sig");
        m.put("x", Jws.b64(fixed32(key.getW().getAffineX())));
        m.put("y", Jws.b64(fixed32(key.getW().getAffineY())));
        return m;
    }

    public static ECPublicKey toKey(Map<String, Object> jwk) {
        if (!"EC".equals(jwk.get("kty")) || !"P-256".equals(jwk.get("crv"))) {
            throw new IllegalArgumentException("JWK não é EC P-256");
        }
        try {
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = params.getParameterSpec(ECParameterSpec.class);
            ECPoint w = new ECPoint(new BigInteger(1, Jws.unb64((String) jwk.get("x"))),
                    new BigInteger(1, Jws.unb64((String) jwk.get("y"))));
            return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, spec));
        } catch (GeneralSecurityException | ClassCastException e) {
            throw new IllegalArgumentException("JWK inválida");
        }
    }

    /** Coordenada como 32 bytes big-endian, sem o byte de sinal que o BigInteger às vezes põe na frente. */
    private static byte[] fixed32(BigInteger n) {
        byte[] raw = n.toByteArray();
        byte[] out = new byte[32];
        int len = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - len, out, 32 - len, len);
        return out;
    }
}
