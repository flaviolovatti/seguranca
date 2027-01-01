package seguranca.tokens.before;

import java.util.HashSet;
import java.util.Set;

/** Refresh token estático e reutilizável: o mesmo valor vale para sempre. */
public final class LongLivedRefreshToken {

    private final String token = "rt-static-0001";
    private final Set<String> revoked = new HashSet<>();

    public String issue() {
        return token;
    }

    // <region before-use>
    /** VULNERÁVEL: nenhum estado é alterado. Cliente legítimo e clone usam o mesmo valor. */
    public boolean refresh(String presented) {
        return token.equals(presented) && !revoked.contains(token);
    }
    // </region>

    public void revoke() {
        revoked.add(token);
    }
}
