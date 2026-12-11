package com.sentinelai.fraud.auth;

import java.time.Instant;

public record LoginResponse(String accessToken, String tokenType, Instant expiresAt, AuthenticatedUser user) {
    public record AuthenticatedUser(String username, String role) {
    }
}
