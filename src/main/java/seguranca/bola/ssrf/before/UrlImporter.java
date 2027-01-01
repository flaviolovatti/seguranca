package seguranca.bola.ssrf.before;

import seguranca.bola.ssrf.Dns;
import seguranca.bola.ssrf.Importer;
import seguranca.bola.ssrf.Internet;

import java.net.URI;

/** Importador como nasce: o servidor busca qualquer URL que o cliente mandar, de dentro da rede. */
public final class UrlImporter implements Importer {

    private final Dns dns;
    private final Internet net;

    public UrlImporter(Dns dns, Internet net) {
        this.dns = dns;
        this.net = net;
    }

    // <region before-ssrf-import>
    /** VULNERÁVEL (API7:2023 SSRF): nenhuma checagem do destino. A rede interna fica ao alcance de quem escreve a URL. */
    @Override
    public String importFrom(String url) {
        URI u = URI.create(url);
        return net.get(dns.resolve(u.getHost()).get(0), u.getHost(), u.getPath());
    }
    // </region>
}
