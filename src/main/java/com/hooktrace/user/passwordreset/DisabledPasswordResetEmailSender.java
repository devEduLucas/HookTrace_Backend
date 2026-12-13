package com.hooktrace.user.passwordreset;

import java.time.Duration;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

/** Local default; deliberately never logs or returns reset tokens. */
@Service
@ConditionalOnProperty(prefix = "app.mail", name = "enabled", havingValue = "false", matchIfMissing = true)
public class DisabledPasswordResetEmailSender implements PasswordResetEmailSender {
    @Override
    public void sendPasswordResetEmail(String recipient, String resetUrl, Duration expiresIn) {
        // Intentionally no-op until SMTP is configured and MAIL_ENABLED=true.
    }
}
