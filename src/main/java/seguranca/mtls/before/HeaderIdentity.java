package seguranca.mtls.before;

import seguranca.mtls.after.SpiffeId;

/** Identidade por cabeçalho: o serviço acredita no que o chamador escreve em {@code X-Workload-Id}. */
public final class HeaderIdentity {

    public static final String HEADER = "X-Workload-Id: ";

    private HeaderIdentity() {
    }

    // <region before-header-identity>
    /** VULNERÁVEL: o cabeçalho é texto escolhido por quem chama, e TLS só do servidor não o prova. */
    public static SpiffeId fromHeader(String line) {
        return SpiffeId.parse(line.substring(HEADER.length()));
    }
    // </region>
}
