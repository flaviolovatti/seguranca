package seguranca.bola.ssrf.after;

import seguranca.bola.ssrf.Dns;
import seguranca.bola.ssrf.Importer;
import seguranca.bola.ssrf.Internet;

import java.net.InetAddress;
import java.net.URI;
import java.util.List;
import java.util.Set;

/** O mesmo importador, com o destino decidido sobre o IP resolvido e a conexão feita nesse IP. */
public final class SafeImporter implements Importer {

    private final Dns dns;
    private final Internet net;

    public SafeImporter(Dns dns, Internet net) {
        this.dns = dns;
        this.net = net;
    }

    // <region after-ssrf-import>
    /** Resolve uma vez, recusa se qualquer endereço for interno e conecta no IP validado, nunca no nome. */
    @Override
    public String importFrom(String url) {
        URI u = URI.create(url);
        if (!Set.of("http", "https").contains(u.getScheme())) {
            throw new IllegalArgumentException("esquema não permitido: " + u.getScheme());
        }
        List<InetAddress> resolved = dns.resolve(u.getHost());   // a única resolução
        for (InetAddress a : resolved) {
            if (IpPolicy.isForbidden(a)) {
                throw new IllegalArgumentException("destino interno bloqueado: " + a.getHostAddress());
            }
        }
        return net.get(resolved.get(0), u.getHost(), u.getPath()); // o nome só vai no cabeçalho Host
    }
    // </region>
}
