package seguranca.bola.bfla;

import seguranca.bola.Role;

/** Requisição já autenticada: {@code role} nulo significa sem token. */
public record Request(String method, String path, String userId, Role role) {
}
