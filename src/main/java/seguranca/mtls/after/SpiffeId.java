package seguranca.mtls.after;

import java.util.Locale;

/** SPIFFE ID: spiffe://trust-domain/path. Esquema e trust domain são case-insensitive. */
public record SpiffeId(String trustDomain, String path) {

    private static final String SCHEME = "spiffe://";

    public SpiffeId {
        if (trustDomain == null || trustDomain.isBlank()) {
            throw new IllegalArgumentException("trust domain vazio");
        }
        if (path == null || !path.startsWith("/") || path.equals("/")) {
            // a folha precisa de um path não raiz; trust domain sozinho não identifica workload
            throw new IllegalArgumentException("SPIFFE ID de folha exige path não raiz");
        }
    }

    // <region after-spiffe-parse>
    public static SpiffeId parse(String uri) {
        if (uri == null || !uri.regionMatches(true, 0, SCHEME, 0, SCHEME.length())) {
            throw new IllegalArgumentException("esquema deve ser spiffe://");
        }
        String rest = uri.substring(SCHEME.length());
        int slash = rest.indexOf('/');
        if (slash < 0) {
            throw new IllegalArgumentException("SPIFFE ID sem path");
        }
        return new SpiffeId(rest.substring(0, slash).toLowerCase(Locale.ROOT), rest.substring(slash));
    }
    // </region>

    public String uri() {
        return SCHEME + trustDomain + path;
    }
}
