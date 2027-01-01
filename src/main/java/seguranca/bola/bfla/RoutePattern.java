package seguranca.bola.bfla;

/** Casa "DELETE /users/{id}" com "DELETE /users/42". Só segmentos {nome}; suficiente para a demo. */
public final class RoutePattern {

    private RoutePattern() {
    }

    public static boolean matches(String pattern, String method, String path) {
        String[] p = pattern.split(" ", 2);
        if (!p[0].equals(method)) {
            return false;
        }
        String[] want = p[1].split("/");
        String[] have = path.split("/");
        if (want.length != have.length) {
            return false;
        }
        for (int i = 0; i < want.length; i++) {
            boolean variable = want[i].startsWith("{") && want[i].endsWith("}");
            if (!variable && !want[i].equals(have[i])) {
                return false;
            }
        }
        return true;
    }
}
