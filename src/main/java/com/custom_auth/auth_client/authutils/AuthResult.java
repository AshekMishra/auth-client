package com.custom_auth.auth_client.authutils;

import java.util.List;

public record AuthResult(
        boolean authenticated,
        String userId,
        List<String> roles,
        String reason
) {
    public static AuthResult success(String userId, List<String> roles) {
        return new AuthResult(true, userId, roles, "Authenticated");
    }

    public static AuthResult failure(String reason) {
        return new AuthResult(false, null, List.of(), reason);
    }
}
