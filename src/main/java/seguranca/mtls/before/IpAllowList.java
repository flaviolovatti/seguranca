package seguranca.mtls.before;

/** Confiança por rede: quem vem da rede interna é considerado de confiança. */
public final class IpAllowList {

    private final String internalPrefix;

    public IpAllowList(String internalPrefix) {
        this.internalPrefix = internalPrefix;
    }

    // <region before-allow>
    /** VULNERÁVEL: o IP de origem não prova identidade. Um pod comprometido na rede passa. */
    public boolean allows(String sourceIp) {
        return sourceIp.startsWith(internalPrefix);
    }
    // </region>
}
