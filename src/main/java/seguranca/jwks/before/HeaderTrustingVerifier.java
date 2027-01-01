package seguranca.jwks.before;

import seguranca.jwks.support.Json;
import seguranca.jwks.support.Jws;
import seguranca.jwks.support.Jwk;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;

/**
 * VULNERÁVEL: um verificador "genérico" que recebe o material da chave e deixa o cabeçalho do token escolher o
 * algoritmo. Era o comportamento padrão de várias bibliotecas de JWT até 2015.
 */
public final class HeaderTrustingVerifier {

    private final String publicJwkJson;

    /** A chave pública do emissor, guardada como o texto do JWK que veio do JWKS. */
    public HeaderTrustingVerifier(String publicJwkJson) {
        this.publicJwkJson = publicJwkJson;
    }

    // <region before-verify>
    public boolean verify(String token) {
        Jws.Parts p = Jws.parse(token);
        String alg = String.valueOf(p.header().get("alg"));
        byte[] input = p.signingInput().getBytes(StandardCharsets.US_ASCII);
        try {
            switch (alg) {
                case "none":                  // "sem assinatura": o próprio token diz que não precisa
                    return true;
                case "HS256": {               // o material da chave vira segredo HMAC, e ele é público
                    Mac mac = Mac.getInstance("HmacSHA256");
                    mac.init(new SecretKeySpec(publicJwkJson.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
                    return MessageDigest.isEqual(mac.doFinal(input), p.signature());
                }
                case "ES256": {
                    Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
                    s.initVerify(Jwk.toKey(Json.readObject(publicJwkJson)));
                    s.update(input);
                    return s.verify(p.signature());
                }
                default:
                    return false;
            }
        } catch (GeneralSecurityException e) {
            return false;
        }
    }
    // </region>
}
