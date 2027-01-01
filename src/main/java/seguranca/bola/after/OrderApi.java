package seguranca.bola.after;

import seguranca.bola.Order;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Mesmo endpoint, com autorização em nível de objeto. */
public final class OrderApi {

    private final Map<String, Order> orders = new ConcurrentHashMap<>();

    public void add(Order order) {
        orders.put(order.id(), order);
    }

    // <region after-get-order>
    /**
     * CORRIGIDO: autorização em nível de objeto. Pedido alheio e pedido inexistente
     * produzem a mesma resposta, então o endpoint não confirma quais IDs existem.
     */
    public Optional<Order> getOrder(String authenticatedUserId, String orderId) {
        return Optional.ofNullable(orders.get(orderId))
                .filter(o -> o.ownerId().equals(authenticatedUserId));
    }
    // </region>
}
