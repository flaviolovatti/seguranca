package seguranca.bola.ssrf;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** A rede simulada: o que existe em cada IP e quem foi contatado, na ordem. */
public final class Internet {

    /** Metadados da nuvem, só alcançáveis de dentro. Valores de mentira. */
    public static final String METADATA = "role=app-role token=FAKE-TOKEN";
    public static final String ADMIN_CONSOLE = "console de administração: 3 usuários";
    public static final String PUBLIC_PAGE = "<html>página pública</html>";

    private final Map<String, String> byIp = Map.of(
            "169.254.169.254", METADATA,
            "127.0.0.1", ADMIN_CONSOLE,
            "203.0.113.10", PUBLIC_PAGE); // 203.0.113.0/24 é faixa de documentação; faz o papel de IP público
    private final List<String> contacted = new ArrayList<>();

    /** Conecta num IP e devolve o corpo. {@code hostHeader} é o nome que vai no cabeçalho Host, não o destino. */
    public String get(InetAddress ip, String hostHeader, String path) {
        contacted.add(ip.getHostAddress());
        String body = byIp.get(ip.getHostAddress());
        if (body == null) {
            throw new IllegalArgumentException("sem rota para " + ip.getHostAddress());
        }
        return body;
    }

    public List<String> contacted() {
        return List.copyOf(contacted);
    }
}
