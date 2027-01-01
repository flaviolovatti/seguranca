package seguranca.bola.ssrf;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Resolvedor simulado: a demo não faz nenhuma consulta de DNS de verdade. Literais de IP (inclusive "2130706433",
 * que o Java lê como 127.0.0.1) são lidos pelo próprio JDK, sem rede.
 */
public interface Dns {

    List<InetAddress> resolve(String host);

    /** Nomes fixos: cada nome sempre responde o mesmo. */
    static Dns fixed(Map<String, String> names) {
        return host -> {
            if (isLiteral(host)) {
                return List.of(literal(host));
            }
            String ip = names.get(host);
            if (ip == null) {
                throw new IllegalArgumentException("nome desconhecido: " + host);
            }
            return List.of(literal(ip));
        };
    }

    /** DNS de um atacante: responde um IP público na primeira consulta e um IP interno nas seguintes (TTL zero). */
    static Dns rebinding(String name, String firstIp, String nextIp) {
        var calls = new AtomicInteger();
        return host -> {
            if (!host.equals(name)) {
                throw new IllegalArgumentException("nome desconhecido: " + host);
            }
            return List.of(literal(calls.getAndIncrement() == 0 ? firstIp : nextIp));
        };
    }

    private static boolean isLiteral(String host) {
        return host.matches("[0-9.]+") || host.contains(":");
    }

    private static InetAddress literal(String text) {
        try {
            return InetAddress.getByName(text.replace("[", "").replace("]", ""));
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("endereço inválido: " + text, e);
        }
    }
}
