package seguranca.bola.bfla.after;

import seguranca.bola.Role;
import seguranca.bola.bfla.Request;
import seguranca.bola.bfla.Response;
import seguranca.bola.bfla.RoutePattern;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;

/** O mesmo roteador, mas cada rota nasce com a função mínima exigida. Sem função declarada, a rota não é registrada. */
public final class SecuredRouter {

    private record Route(String pattern, Role required, Function<Request, Response> handler) {
    }

    private final List<Route> routes = new ArrayList<>();

    // <region after-bfla-route>
    /** Negado por padrão: não existe como registrar uma rota sem dizer quem pode chamá-la. */
    public void route(String pattern, Role required, Function<Request, Response> handler) {
        routes.add(new Route(pattern, Objects.requireNonNull(required, "rota sem função mínima: " + pattern), handler));
    }
    // </region>

    // <region after-bfla-handle>
    /** Autenticação (401), depois autorização por operação (403), depois o handler. */
    public Response handle(Request r) {
        if (r.role() == null) {
            return new Response(401, "sem token");
        }
        for (Route route : routes) {
            if (RoutePattern.matches(route.pattern(), r.method(), r.path())) {
                return r.role().atLeast(route.required())
                        ? route.handler().apply(r)
                        : new Response(403, "função insuficiente para " + route.pattern());
            }
        }
        return new Response(404, "não existe");
    }
    // </region>
}
