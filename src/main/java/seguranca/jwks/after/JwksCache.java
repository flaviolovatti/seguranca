package seguranca.jwks.after;

import seguranca.jwks.support.Json;
import seguranca.jwks.support.JwksEndpoint;
import seguranca.jwks.support.Jwk;

import java.security.interfaces.ECPublicKey;
import java.io.Serial;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * O lado do verificador: guarda o JWKS por um TTL, busca de novo quando aparece um {@code kid} que não conhece (no
 * máximo uma vez por {@code cooldown}) e decide o que fazer se o endpoint cair com o cache vencido.
 */
public final class JwksCache {

    /** Com o cache vencido e o endpoint fora do ar: recusar tudo, ou seguir com as chaves velhas por um tempo. */
    public enum StalePolicy { FAIL_CLOSED, SERVE_STALE }

    /** A chave não pôde ser obtida. O verificador recusa o token. */
    public static final class KeyUnavailableException extends IllegalArgumentException {
        @Serial
        private static final long serialVersionUID = 1L;

        public KeyUnavailableException(String message) {
            super(message);
        }
    }

    private final JwksEndpoint endpoint;
    private final Duration ttl;
    private final Duration cooldown;
    private final StalePolicy policy;
    private final Duration maxStale;
    private Map<String, Map<String, Object>> keys = Map.of();
    private Instant fetchedAt;
    private Instant lastAttempt;

    public JwksCache(JwksEndpoint endpoint, Duration ttl, Duration cooldown, StalePolicy policy, Duration maxStale) {
        this.endpoint = endpoint;
        this.ttl = ttl;
        this.cooldown = cooldown;
        this.policy = policy;
        this.maxStale = maxStale;
    }

    // <region after-cache>
    public Map<String, Object> jwk(String kid, Instant now) {
        if (expired(now) && mayFetch(now)) refresh(now);
        if (expired(now)) {
            boolean staleOk = policy == StalePolicy.SERVE_STALE && fetchedAt != null
                    && now.isBefore(fetchedAt.plus(ttl).plus(maxStale));
            if (!staleOk) throw new KeyUnavailableException("JWKS vencido e emissor fora do ar");
        }
        if (!keys.containsKey(kid) && mayFetch(now)) {
            refresh(now);                     // chave nova publicada depois da última busca?
        }
        Map<String, Object> jwk = keys.get(kid);
        if (jwk == null) throw new KeyUnavailableException("kid desconhecido: " + kid);
        return jwk;
    }
    // </region>

    public ECPublicKey key(String kid, Instant now) {
        return Jwk.toKey(jwk(kid, now));
    }

    private boolean expired(Instant now) {
        return fetchedAt == null || !now.isBefore(fetchedAt.plus(ttl));
    }

    /** Uma busca por {@code cooldown}, no máximo: nem um kid inventado nem um endpoint caído viram rajada de buscas. */
    private boolean mayFetch(Instant now) {
        return lastAttempt == null || !now.isBefore(lastAttempt.plus(cooldown));
    }

    @SuppressWarnings("unchecked")
    private void refresh(Instant now) {
        lastAttempt = now;
        try {
            Map<String, Map<String, Object>> next = new LinkedHashMap<>();
            for (Object k : (List<Object>) Json.readObject(endpoint.fetch(now)).get("keys")) {
                Map<String, Object> jwk = (Map<String, Object>) k;
                next.put((String) jwk.get("kid"), jwk);
            }
            keys = next;
            fetchedAt = now;
        } catch (JwksEndpoint.UnavailableException e) {
            // fica com o que já tinha; quem decide se ainda vale é jwk()
        }
    }
}
