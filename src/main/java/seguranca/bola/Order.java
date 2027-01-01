package seguranca.bola;

/** Pedido de um cliente. */
public record Order(String id, String ownerId, String item) {
}
