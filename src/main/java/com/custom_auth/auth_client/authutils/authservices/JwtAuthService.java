package com.custom_auth.auth_client.authutils.authservices;

import com.custom_auth.auth_client.authutils.AuthClient;
import com.custom_auth.auth_client.authutils.AuthResult;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.RemoteJWKSet;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.nimbusds.jwt.proc.JWTProcessor;


import java.net.MalformedURLException;
import java.net.URL;

public class JwtAuthService implements AuthClient {

    private final RemoteJWKSet<SecurityContext> jwkSet;
    private final JWTProcessor<SecurityContext> jwtProcessor;

    public JwtAuthService(String jwksUrl) throws MalformedURLException {

        this.jwkSet = new RemoteJWKSet<>(new URL(jwksUrl));

        JWSKeySelector<SecurityContext> keySelector =
                new JWSVerificationKeySelector<>(
                        JWSAlgorithm.RS256, jwkSet
                );

        DefaultJWTProcessor<SecurityContext> processor =
                new DefaultJWTProcessor<>();

        processor.setJWSKeySelector(keySelector);

        this.jwtProcessor = processor;
    }

    @Override
    public AuthResult authenticate(String token) {
        try {
            JWTClaimsSet claims = jwtProcessor.process(token, null);

            return AuthResult.success(
                    claims.getSubject(),
                    claims.getStringListClaim("roles")
            );

        } catch (Exception e) {
            return AuthResult.failure("INVALID TOKEN");
        }
    }
}

