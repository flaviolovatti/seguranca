package seguranca.jwks.support;

import java.io.Serial;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * O endpoint JWKS do emissor, simulado: o que se publica só fica visível depois de {@code propagation} (o CDN na
 * frente do endpoint), e o endpoint pode ficar fora do ar numa janela. O relógio é o do chamador.
 */
public final class JwksEndpoint {

    /** O endpoint não respondeu. */
    public static final class UnavailableException extends Exception {
        @Serial
        private static final long serialVersionUID = 1L;

        public UnavailableException(String message) {
            super(message);
        }
    }

    private record Version(Instant visibleAt, String json) {
    }

    private final Duration propagation;
    private final List<Version> versions = new ArrayList<>();
    private Instant downFrom = Instant.MAX;
    private Instant downUntil = Instant.MAX;
    private int fetches;

    public JwksEndpoint(Duration propagation) {
        this.propagation = propagation;
    }

    /** Publica um conjunto de chaves públicas (JWK); ele aparece para quem busca em {@code at + propagation}. */
    public void publish(List<Map<String, Object>> keys, Instant at) {
        versions.add(new Version(at.plus(propagation), Json.write(Map.of("keys", keys))));
    }

    public void down(Instant from, Instant until) {
        this.downFrom = from;
        this.downUntil = until;
    }

    public String fetch(Instant now) throws UnavailableException {
        fetches++;
        if (!now.isBefore(downFrom) && now.isBefore(downUntil)) {
            throw new UnavailableException("JWKS fora do ar");
        }
        String visible = null;
        for (Version v : versions) {
            if (!now.isBefore(v.visibleAt())) visible = v.json();
        }
        if (visible == null) throw new UnavailableException("nada publicado ainda");
        return visible;
    }

    public int fetches() {
        return fetches;
    }
}
