package com.hooktrace.user.passwordreset;

import java.nio.charset.StandardCharsets;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public final class PasswordResetDtos {
    private PasswordResetDtos() {
    }

    public record ForgotPasswordRequest(
            @NotBlank @Email @Size(max = 254) String email
    ) {
    }

    public record ResetPasswordRequest(
            @NotBlank @Size(min = 40, max = 100) String token,
            @NotBlank @Size(min = 8) String newPassword
    ) {
        @AssertTrue(message = "a senha deve ter no máximo 72 bytes")
        public boolean isPasswordWithinLimit() {
            return newPassword == null
                    || newPassword.getBytes(StandardCharsets.UTF_8).length <= 72;
        }
    }

    public record MessageResponse(String message) {
    }
}
