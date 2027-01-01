package seguranca.jwks.support;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.function.Function;

/** Formato compacto do JWS (RFC 7515): base64url(cabeçalho) . base64url(claims) . base64url(assinatura). */
public final class Jws {

    private static final Base64.Encoder ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DEC = Base64.getUrlDecoder();

    /** As três partes de um token, já decodificadas. A assinatura cobre {@link #signingInput()}. */
    public record Parts(Map<String, Object> header, Map<String, Object> claims, byte[] signature, String signingInput) {
    }

    private Jws() {
    }

    public static String b64(byte[] bytes) {
        return ENC.encodeToString(bytes);
    }

    public static byte[] unb64(String text) {
        try {
            return DEC.decode(text);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("base64url inválido");
        }
    }

    /** Monta o token; {@code signer} recebe os bytes do signing input e devolve a assinatura (vazia no alg=none). */
    public static String encode(Map<String, Object> header, Map<String, Object> claims, Function<byte[], byte[]> signer) {
        String input = b64(Json.write(header).getBytes(StandardCharsets.UTF_8)) + "."
                + b64(Json.write(claims).getBytes(StandardCharsets.UTF_8));
        return input + "." + b64(signer.apply(input.getBytes(StandardCharsets.US_ASCII)));
    }

    public static Parts parse(String token) {
        String[] p = token.split("\\.", -1);
        if (p.length != 3) throw new IllegalArgumentException("token sem três partes");
        return new Parts(
                Json.readObject(new String(unb64(p[0]), StandardCharsets.UTF_8)),
                Json.readObject(new String(unb64(p[1]), StandardCharsets.UTF_8)),
                unb64(p[2]),
                p[0] + "." + p[1]);
    }
}
