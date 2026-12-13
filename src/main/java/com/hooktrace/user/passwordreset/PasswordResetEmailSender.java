package com.hooktrace.user.passwordreset;

import java.time.Duration;

public interface PasswordResetEmailSender {
    void sendPasswordResetEmail(String recipient, String resetUrl, Duration expiresIn);
}
