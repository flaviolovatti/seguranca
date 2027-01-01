package seguranca.bola.ssrf.before;

import seguranca.bola.ssrf.Dns;
import seguranca.bola.ssrf.Importer;
import seguranca.bola.ssrf.Internet;

import java.net.URI;
import java.util.Set;

/** A primeira correção que costuma aparecer: bloquear o texto do host. */
public final class StringDenyListImporter implements Importer {

    private static final Set<String> DENIED = Set.of("localhost", "127.0.0.1", "169.254.169.254");

    private final Dns dns;
    private final Internet net;

    public StringDenyListImporter(Dns dns, Internet net) {
        this.dns = dns;
        this.net = net;
    }

    // <region before-ssrf-denylist>
    /** INSUFICIENTE: compara o texto do host, e o mesmo IP tem muitas escritas, além de nomes que resolvem para ele. */
    @Override
    public String importFrom(String url) {
        URI u = URI.create(url);
        if (DENIED.contains(u.getHost())) {
            throw new IllegalArgumentException("host bloqueado: " + u.getHost());
        }
        return net.get(dns.resolve(u.getHost()).get(0), u.getHost(), u.getPath());
    }
    // </region>
}
