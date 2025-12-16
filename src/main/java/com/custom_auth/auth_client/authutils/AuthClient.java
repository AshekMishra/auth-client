package com.custom_auth.auth_client.authutils;

import java.util.List;

public interface AuthClient {
    AuthResult authenticate(String jwt);
}

