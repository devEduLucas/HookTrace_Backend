package com.hooktrace.user;

import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.security.AuthRateLimiter;
import com.hooktrace.security.JwtTokenService;
import com.hooktrace.security.RefreshTokenService;
import com.hooktrace.user.AuthDtos.LoginRequest;
import com.hooktrace.user.AuthDtos.RefreshRequest;
import com.hooktrace.user.AuthDtos.RegisterRequest;
import com.hooktrace.user.AuthDtos.TokenResponse;
import com.hooktrace.user.AuthDtos.UserResponse;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthService {

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final AuthRateLimiter rateLimiter;
    private final JwtTokenService jwtTokenService;
    private final RefreshTokenService refreshTokenService;
    private final String timingSafeDummyHash;

    public AuthService(
            UserRepository users,
            PasswordEncoder passwordEncoder,
            AuthRateLimiter rateLimiter,
            JwtTokenService jwtTokenService,
            RefreshTokenService refreshTokenService
    ) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.rateLimiter = rateLimiter;
        this.jwtTokenService = jwtTokenService;
        this.refreshTokenService = refreshTokenService;
        this.timingSafeDummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    public UserResponse register(RegisterRequest request, String clientIp) {
        rateLimiter.consumeRegistration(clientIp);
        User user = new User(
                request.name().trim(),
                normalize(request.email()),
                passwordEncoder.encode(request.password())
        );

        try {
            return UserResponse.from(users.saveAndFlush(user));
        } catch (DataIntegrityViolationException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "E-mail já cadastrado.");
        }
    }

    /**
     * Locks the account row before checking the password and issuing a session.
     * Failed-login counters must commit even though the API returns HTTP 401.
     */
    @Transactional(
            isolation = Isolation.READ_COMMITTED,
            noRollbackFor = {ResponseStatusException.class, com.hooktrace.security.RateLimitExceededException.class}
    )
    public TokenResponse login(LoginRequest request, String clientIp) {
        String email = normalize(request.email());
        rateLimiter.ensureLoginAllowed(email, clientIp);

        // Read only the id first. Loading the entity before the lock could leave a stale password hash
        // in the persistence context while a password reset is changing it.
        Optional<User> user = users.findIdByEmail(email)
                .flatMap(users::findByIdForUpdate)
                .filter(found -> found.getEmail().equals(email));
        // Re-check while holding the account lock so concurrent attempts observe committed failures.
        rateLimiter.ensureLoginAllowed(email, clientIp);

        String passwordHash = user.map(User::getPasswordHash).orElse(timingSafeDummyHash);
        boolean passwordMatches = passwordEncoder.matches(request.password(), passwordHash);

        if (user.isEmpty() || !passwordMatches) {
            rateLimiter.recordLoginFailure(email, clientIp);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "E-mail ou senha inválidos.");
        }

        // A valid login clears only this account's failures, not failures from other accounts at this IP.
        rateLimiter.clearLoginAccountFailures(email);
        return issueTokenPair(user.get().getId(), refreshTokenService.issue(user.get()));
    }

    public TokenResponse refresh(RefreshRequest request) {
        RefreshTokenService.RotationResult rotation = refreshTokenService.rotate(request.refreshToken());
        if (!rotation.valid()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Refresh token inválido ou expirado.");
        }
        return issueTokenPair(rotation.userId(), rotation.refreshToken());
    }

    public void logout(Long userId, String refreshToken) {
        refreshTokenService.revokeFamilyForUser(refreshToken, userId);
    }

    private TokenResponse issueTokenPair(
            Long userId,
            RefreshTokenService.IssuedRefreshToken refreshToken
    ) {
        JwtTokenService.IssuedAccessToken accessToken = jwtTokenService.issue(userId);
        return new TokenResponse(
                accessToken.value(),
                "Bearer",
                accessToken.expiresInSeconds(),
                refreshToken.value(),
                refreshToken.expiresInSeconds()
        );
    }

    public UserResponse findById(Long id) {
        return users.findById(id)
                .map(UserResponse::from)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));
    }

    public static String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
