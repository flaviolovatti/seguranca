package seguranca.bola.ssrf.after;

import java.net.Inet6Address;
import java.net.InetAddress;

/** Quais destinos um importador de URL nunca deve alcançar, decidido sobre o endereço já resolvido. */
public final class IpPolicy {

    private IpPolicy() {
    }

    // <region after-ssrf-ip-policy>
    /** Loopback, link-local (inclui os metadados da nuvem em 169.254.169.254), redes privadas, multicast, CGNAT e ULA IPv6. */
    public static boolean isForbidden(InetAddress a) {
        byte[] b = a.getAddress();
        boolean carrierGradeNat = b.length == 4 && (b[0] & 0xFF) == 100 && (b[1] & 0xC0) == 64;
        boolean uniqueLocalV6 = a instanceof Inet6Address && (b[0] & 0xFE) == 0xFC;
        return a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress()
                || a.isSiteLocalAddress() || a.isMulticastAddress() || carrierGradeNat || uniqueLocalV6;
    }
    // </region>
}
