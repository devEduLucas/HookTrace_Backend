package com.hooktrace.user;

import java.nio.charset.StandardCharsets;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class AuthDtos {

    private AuthDtos() {
    }

    public record RegisterRequest(
            @NotBlank @Size(max = 120) String name,
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(min = 8) String password
    ) {
        @AssertTrue(message = "a senha deve ter no máximo 72 bytes")
        public boolean isPasswordWithinLimit() {
            return withinBcryptLimit(password);
        }
    }

    public record LoginRequest(
            @NotBlank @Size(max = 254) String email,
            @NotBlank String password
    ) {
        @AssertTrue(message = "a senha deve ter no máximo 72 bytes")
        public boolean isPasswordWithinLimit() {
            return withinBcryptLimit(password);
        }
    }

    public record RefreshRequest(@NotBlank @Size(max = 100) String refreshToken) {
    }

    public record LogoutRequest(@NotBlank @Size(max = 100) String refreshToken) {
    }

    public record TokenResponse(
            String accessToken,
            String tokenType,
            long expiresIn,
            String refreshToken,
            long refreshExpiresIn
    ) {
    }

    public record UserResponse(Long id, String name, String email) {

        static UserResponse from(User user) {
            return new UserResponse(user.getId(), user.getName(), user.getEmail());
        }
    }

    private static boolean withinBcryptLimit(String password) {
        return password == null || password.getBytes(StandardCharsets.UTF_8).length <= 72;
    }
}
