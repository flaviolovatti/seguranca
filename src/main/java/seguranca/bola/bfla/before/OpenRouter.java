package seguranca.bola.bfla.before;

import seguranca.bola.bfla.Request;
import seguranca.bola.bfla.Response;
import seguranca.bola.bfla.RoutePattern;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/** Roteador como costuma nascer: a pergunta é "está autenticado?", e a função de quem chama não entra. */
public final class OpenRouter {

    private final Map<String, Function<Request, Response>> routes = new LinkedHashMap<>();

    public void route(String pattern, Function<Request, Response> handler) {
        routes.put(pattern, handler);
    }

    // <region before-bfla-handle>
    /** VULNERÁVEL (API5:2023 BFLA): a rota administrativa só exige estar autenticado. */
    public Response handle(Request r) {
        if (r.role() == null) {
            return new Response(401, "sem token");
        }
        for (var e : routes.entrySet()) {
            if (RoutePattern.matches(e.getKey(), r.method(), r.path())) {
                return e.getValue().apply(r);
            }
        }
        return new Response(404, "não existe");
    }
    // </region>
}
