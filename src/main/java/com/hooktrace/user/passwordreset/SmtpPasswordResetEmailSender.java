package com.hooktrace.user.passwordreset;

import java.time.Duration;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnProperty(prefix = "app.mail", name = "enabled", havingValue = "true")
public class SmtpPasswordResetEmailSender implements PasswordResetEmailSender {

    private static final Logger LOGGER = LoggerFactory.getLogger(SmtpPasswordResetEmailSender.class);
    private final JavaMailSender mailSender;
    private final String from;

    public SmtpPasswordResetEmailSender(
            JavaMailSender mailSender,
            @Value("${app.mail.from:no-reply@hooktrace.local}") String from
    ) {
        this.mailSender = mailSender;
        this.from = from;
    }

    @Override
    @Async
    public void sendPasswordResetEmail(String recipient, String resetUrl, Duration expiresIn) {
        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(from);
            message.setTo(recipient);
            message.setSubject("Redefinição de senha — HookTrace");
            message.setText("""
                    Recebemos uma solicitação para redefinir a senha da sua conta HookTrace.

                    Acesse o link abaixo para escolher uma nova senha:
                    %s

                    O link expira em %d minutos e só pode ser utilizado uma vez.
                    Se você não solicitou a redefinição, ignore esta mensagem.
                    """.formatted(resetUrl, Math.max(1, expiresIn.toMinutes())));
            mailSender.send(message);
        } catch (MailException exception) {
            // Never log recipient, reset token or URL.
            LOGGER.warn("Password reset e-mail delivery failed; SMTP configuration should be checked.");
        }
    }
}
