package seguranca.bola.ssrf.before;

import seguranca.bola.ssrf.Dns;
import seguranca.bola.ssrf.Importer;
import seguranca.bola.ssrf.Internet;
import seguranca.bola.ssrf.after.IpPolicy;

import java.net.InetAddress;
import java.net.URI;

/** Valida o IP certo, mas conecta pelo nome: o nome é resolvido uma segunda vez, e a resposta pode ter mudado. */
public final class ValidateThenRefetchImporter implements Importer {

    private final Dns dns;
    private final Internet net;

    public ValidateThenRefetchImporter(Dns dns, Internet net) {
        this.dns = dns;
        this.net = net;
    }

    // <region before-ssrf-rebinding>
    /** VULNERÁVEL a DNS rebinding: confere a primeira resolução e conecta com a segunda (time-of-check, time-of-use). */
    @Override
    public String importFrom(String url) {
        URI u = URI.create(url);
        for (InetAddress a : dns.resolve(u.getHost())) {   // resolução 1: só para conferir
            if (IpPolicy.isForbidden(a)) {
                throw new IllegalArgumentException("destino interno bloqueado: " + a.getHostAddress());
            }
        }
        return net.get(dns.resolve(u.getHost()).get(0), u.getHost(), u.getPath()); // resolução 2: a que conecta
    }
    // </region>
}
