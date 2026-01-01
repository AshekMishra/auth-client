package com.customauth.authclient.authutils;

public interface AuthClient {
    AuthResult authenticate(String jwt);
}
