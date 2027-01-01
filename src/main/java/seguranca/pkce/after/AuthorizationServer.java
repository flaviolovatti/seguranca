package seguranca.pkce.after;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Authorization server mínimo: emite código amarrado ao challenge e valida na troca. */
public final class AuthorizationServer {

    public record AuthorizationRequest(String clientId, String redirectUri,
                                       String codeChallenge, String codeChallengeMethod) {
    }

    private record Grant(String clientId, String redirectUri, String codeChallenge) {
    }

    private final Map<String, String> registeredRedirectUris; // clientId -> URI exata
    private final Map<String, Grant> pendingCodes = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    public AuthorizationServer(Map<String, String> registeredRedirectUris) {
        this.registeredRedirectUris = Map.copyOf(registeredRedirectUris);
    }

    // <region after-authorize>
    /** Passo 1: usuário já autenticado. Devolve o código de uso único. */
    public String authorize(AuthorizationRequest req) {
        if (!"S256".equals(req.codeChallengeMethod())) {
            throw new IllegalArgumentException("code_challenge_method deve ser S256");
        }
        if (req.codeChallenge() == null || req.codeChallenge().isBlank()) {
            throw new IllegalArgumentException("PKCE é obrigatório no OAuth 2.1");
        }
        if (!req.redirectUri().equals(registeredRedirectUris.get(req.clientId()))) {
            throw new IllegalArgumentException("redirect_uri não corresponde ao registrado");
        }
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        String code = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        pendingCodes.put(code, new Grant(req.clientId(), req.redirectUri(), req.codeChallenge()));
        return code;
    }
    // </region>

    // <region after-exchange>
    /**
     * Passo 2: troca code + code_verifier por sucesso.
     * O código é consumido antes de validar: uso único, mesmo em falha.
     */
    public boolean exchange(String code, String clientId, String redirectUri, String codeVerifier) {
        if (code == null) {
            return false;
        }
        Grant grant = pendingCodes.remove(code);
        if (grant == null) {
            return false;
        }
        if (!Pkce.isValidVerifier(codeVerifier)) {
            return false;
        }
        if (!grant.clientId().equals(clientId) || !grant.redirectUri().equals(redirectUri)) {
            return false;
        }
        byte[] computed = Pkce.s256Challenge(codeVerifier).getBytes(StandardCharsets.US_ASCII);
        byte[] expected = grant.codeChallenge().getBytes(StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(computed, expected); // comparação em tempo constante
    }
    // </region>
}
