package seguranca.bola.before;

import seguranca.bola.Order;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Endpoint de pedidos como costuma nascer: autenticado, mas sem checar o dono do objeto. */
public final class OrderApi {

    private final Map<String, Order> orders = new ConcurrentHashMap<>();

    public void add(Order order) {
        orders.put(order.id(), order);
    }

    // <region before-get-order>
    /**
     * VULNERÁVEL (API1:2023 BOLA): o usuário está autenticado, mas não se confere
     * se o pedido pertence a ele.
     */
    public Optional<Order> getOrder(String authenticatedUserId, String orderId) {
        return Optional.ofNullable(orders.get(orderId));
    }
    // </region>
}
