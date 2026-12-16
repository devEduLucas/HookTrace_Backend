package com.hooktrace.user.passwordreset;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import com.hooktrace.security.AuthRateLimiter;
import com.hooktrace.security.RateLimitExceededException;
import com.hooktrace.security.RefreshTokenRepository;
import com.hooktrace.security.TokenDigests;
import com.hooktrace.user.AuthService;
import com.hooktrace.user.User;
import com.hooktrace.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.util.UriComponentsBuilder;

@Service
public class PasswordResetService {

    private static final Logger LOGGER = LoggerFactory.getLogger(PasswordResetService.class);
    private static final String GENERIC_MESSAGE =
            "Se a conta estiver cadastrada, você receberá as instruções para redefinir sua senha.";

    private final UserRepository users;
    private final PasswordResetTokenRepository resetTokens;
    private final RefreshTokenRepository refreshTokens;
    private final PasswordEncoder passwordEncoder;
    private final AuthRateLimiter rateLimiter;
    private final PasswordResetEmailSender emailSender;
    private final Duration tokenExpiration;
    private final String resetBaseUrl;

    public PasswordResetService(
            UserRepository users,
            PasswordResetTokenRepository resetTokens,
            RefreshTokenRepository refreshTokens,
            PasswordEncoder passwordEncoder,
            AuthRateLimiter rateLimiter,
            PasswordResetEmailSender emailSender,
            @Value("${app.auth.password-reset-token-expiration:PT30M}") Duration tokenExpiration,
            @Value("${app.mail.password-reset-url:http://localhost:5173/reset-password}") String resetBaseUrl
    ) {
        if (tokenExpiration.isZero() || tokenExpiration.isNegative()) {
            throw new IllegalArgumentException("PASSWORD_RESET_TOKEN_EXPIRATION deve ser maior que zero.");
        }
        validateResetUrl(resetBaseUrl);
        this.users = users;
        this.resetTokens = resetTokens;
        this.refreshTokens = refreshTokens;
        this.passwordEncoder = passwordEncoder;
        this.rateLimiter = rateLimiter;
        this.emailSender = emailSender;
        this.tokenExpiration = tokenExpiration;
        this.resetBaseUrl = resetBaseUrl;
    }

    @Transactional(noRollbackFor = RateLimitExceededException.class)
    public void requestReset(String submittedEmail, String clientIp) {
        String email = AuthService.normalize(submittedEmail);
        rateLimiter.ensurePasswordResetAllowed(email, clientIp);
        rateLimiter.recordPasswordResetRequest(email, clientIp);

        Optional<Long> userId = users.findIdByEmail(email);
        if (userId.isEmpty()) return;

        Optional<User> foundUser = users.findByIdForUpdate(userId.get())
                .filter(user -> user.getEmail().equals(email));
        if (foundUser.isEmpty()) return;

        User user = foundUser.get();
        Instant now = Instant.now();
        resetTokens.markAllActiveForUserAsUsed(user.getId(), now);

        String rawToken = TokenDigests.newOpaqueToken();
        resetTokens.saveAndFlush(new PasswordResetToken(
                user,
                TokenDigests.sha256(rawToken),
                now.plus(tokenExpiration),
                now
        ));

        // Use a fragment so the token is not sent in HTTP requests or referrer headers.
        String resetUrl = UriComponentsBuilder.fromUriString(resetBaseUrl)
                .fragment("token=" + rawToken)
                .build()
                .encode()
                .toUriString();
        String recipient = user.getEmail();

        // E-mail is dispatched only after the token row commits.
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                try {
                    emailSender.sendPasswordResetEmail(recipient, resetUrl, tokenExpiration);
                } catch (RuntimeException exception) {
                    // A mail-dispatch failure must not reveal account existence or token data.
                    LOGGER.warn("Password reset e-mail dispatch could not be queued.");
                }
            }
        });
    }

    /**
     * Account row is always locked before token rows. This uses the same lock
     * order as reset requests, login and refresh-token operations.
     */
    @Transactional
    public boolean resetPassword(String rawToken, String newPassword) {
        if (rawToken == null || rawToken.isBlank()) return false;

        String tokenHash = TokenDigests.sha256(rawToken);
        Optional<Long> userId = resetTokens.findUserIdByTokenHash(tokenHash);
        if (userId.isEmpty()) return false;

        Optional<User> lockedUser = users.findByIdForUpdate(userId.get());
        if (lockedUser.isEmpty()) return false;

        Optional<PasswordResetToken> found = resetTokens.findByTokenHashForUpdate(tokenHash);
        if (found.isEmpty()) return false;

        PasswordResetToken token = found.get();
        if (!token.getUser().getId().equals(lockedUser.get().getId())) return false;

        Instant now = Instant.now();
        if (token.isUsed() || token.isExpired(now)) return false;

        User user = lockedUser.get();
        token.markUsed(now);
        user.changePasswordHash(passwordEncoder.encode(newPassword));

        resetTokens.markAllActiveForUserAsUsed(user.getId(), now);
        refreshTokens.revokeAllForUser(user.getId(), now);
        rateLimiter.clearLoginAccountFailures(user.getEmail());
        return true;
    }

    public static String genericRequestMessage() {
        return GENERIC_MESSAGE;
    }

    private static void validateResetUrl(String value) {
        URI uri;
        try {
            uri = URI.create(value);
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("PASSWORD_RESET_URL inválida.", exception);
        }

        String scheme = uri.getScheme();
        String host = uri.getHost();
        boolean localDevelopmentHost = "localhost".equalsIgnoreCase(host)
                || "127.0.0.1".equals(host)
                || "[::1]".equals(host)
                || "::1".equals(host);
        boolean https = "https".equalsIgnoreCase(scheme);
        boolean validLocalHttp = "http".equalsIgnoreCase(scheme) && localDevelopmentHost;

        if ((!https && !validLocalHttp)
                || host == null
                || uri.getUserInfo() != null
                || uri.getQuery() != null
                || uri.getFragment() != null) {
            throw new IllegalStateException(
                    "PASSWORD_RESET_URL deve usar HTTPS (HTTP só é permitido em localhost) e não conter credenciais, query ou fragmento."
            );
        }
    }
}
