package seguranca.bola;

/** Função do usuário autenticado. A ordem importa: ADMIN pode tudo o que USER pode. */
public enum Role {
    USER, ADMIN;

    public boolean atLeast(Role required) {
        return ordinal() >= required.ordinal();
    }
}
