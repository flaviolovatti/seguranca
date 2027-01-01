package seguranca.tokens.after;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Refresh token com rotação e detecção de reuso por família. Demo em memória. */
public final class RefreshTokenService {

    public record Issued(String refreshToken, String familyId) {
    }

    private record Entry(String familyId, String keyThumbprint, boolean used) {
    }

    private final Map<String, Entry> tokens = new HashMap<>();
    private final Set<String> revokedFamilies = new HashSet<>();
    private final SecureRandom random = new SecureRandom();

    public synchronized Issued issue(String keyThumbprint) {
        String family = newId();
        String token = newId();
        tokens.put(token, new Entry(family, keyThumbprint, false));
        return new Issued(token, family);
    }

    // <region after-rotate>
    /** Consome o token apresentado e emite o próximo na mesma família. */
    public synchronized Issued rotate(String presented, String presenterKeyThumbprint) {
        Entry e = tokens.get(presented);
        if (e == null) {
            throw new InvalidTokenException("token desconhecido");
        }
        if (revokedFamilies.contains(e.familyId())) {
            throw new InvalidTokenException("família revogada");
        }
        if (!e.keyThumbprint().equals(presenterKeyThumbprint)) {
            throw new InvalidTokenException("chave do apresentador não confere com a do token");
        }
        if (e.used()) {
            // token já rotacionado foi apresentado de novo: clone ou vazamento
            revokedFamilies.add(e.familyId());
            throw new ReuseDetectedException("reuso detectado; família revogada");
        }
        tokens.put(presented, new Entry(e.familyId(), e.keyThumbprint(), true));
        String next = newId();
        tokens.put(next, new Entry(e.familyId(), e.keyThumbprint(), false));
        return new Issued(next, e.familyId());
    }
    // </region>

    public synchronized void revokeFamily(String familyId) {
        revokedFamilies.add(familyId);
    }

    public synchronized boolean isActive(String token) {
        Entry e = tokens.get(token);
        return e != null && !e.used() && !revokedFamilies.contains(e.familyId());
    }

    private String newId() {
        byte[] b = new byte[32];
        random.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static final class InvalidTokenException extends RuntimeException {
        public InvalidTokenException(String message) {
            super(message);
        }
    }

    public static final class ReuseDetectedException extends RuntimeException {
        public ReuseDetectedException(String message) {
            super(message);
        }
    }
}
