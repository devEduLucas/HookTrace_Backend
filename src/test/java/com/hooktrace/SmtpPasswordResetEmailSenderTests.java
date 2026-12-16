package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import java.time.Duration;

import com.hooktrace.user.passwordreset.SmtpPasswordResetEmailSender;
import org.junit.jupiter.api.Test;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.mockito.ArgumentCaptor;

class SmtpPasswordResetEmailSenderTests {

    @Test
    void shouldSendPasswordResetMessageWithConfiguredSenderRecipientAndSingleUseLink() {
        JavaMailSender mailSender = mock(JavaMailSender.class);
        SmtpPasswordResetEmailSender sender =
                new SmtpPasswordResetEmailSender(mailSender, "security@example.com");

        String recipient = "customer@example.com";
        String resetUrl = "https://app.example.com/reset-password#token=opaque-reset-token";

        sender.sendPasswordResetEmail(recipient, resetUrl, Duration.ofMinutes(30));

        ArgumentCaptor<SimpleMailMessage> captor = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(captor.capture());
        SimpleMailMessage message = captor.getValue();

        assertEquals("security@example.com", message.getFrom());
        assertArrayEquals(new String[]{recipient}, message.getTo());
        assertEquals("Redefinição de senha — HookTrace", message.getSubject());
        assertTrue(message.getText().contains(resetUrl));
        assertTrue(message.getText().contains("O link expira em 30 minutos"));
        assertTrue(message.getText().contains("só pode ser utilizado uma vez"));
    }

    @Test
    void shouldNotPropagateSmtpDeliveryFailuresOrExposeTheResetTokenInAnException() {
        JavaMailSender mailSender = mock(JavaMailSender.class);
        doThrow(new MailSendException("simulated SMTP failure"))
                .when(mailSender)
                .send(any(SimpleMailMessage.class));
        SmtpPasswordResetEmailSender sender =
                new SmtpPasswordResetEmailSender(mailSender, "security@example.com");

        assertDoesNotThrow(() -> sender.sendPasswordResetEmail(
                "customer@example.com",
                "https://app.example.com/reset-password#token=opaque-reset-token",
                Duration.ofMinutes(30)
        ));

        verify(mailSender).send(any(SimpleMailMessage.class));
    }
}
