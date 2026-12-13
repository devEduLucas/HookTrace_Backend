package com.hooktrace.user;

import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.security.AuthRateLimiter;
import com.hooktrace.user.AuthDtos.LoginRequest;
import com.hooktrace.user.AuthDtos.RegisterRequest;
import com.hooktrace.user.AuthDtos.TokenResponse;
import com.hooktrace.user.AuthDtos.UserResponse;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthService {

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final JwtEncoder jwtEncoder;
    private final AuthRateLimiter rateLimiter;
    private final String timingSafeDummyHash;
    private final long expirationSeconds;

    public AuthService(
            UserRepository users,
            PasswordEncoder passwordEncoder,
            JwtEncoder jwtEncoder,
            AuthRateLimiter rateLimiter,
            org.springframework.beans.factory.annotation.Value("${app.jwt.expiration}") java.time.Duration expiration
    ) {
        if (expiration.isZero() || expiration.isNegative()) {
            throw new IllegalArgumentException("JWT_EXPIRATION deve ser maior que zero.");
        }
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.jwtEncoder = jwtEncoder;
        this.rateLimiter = rateLimiter;
        this.timingSafeDummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
        this.expirationSeconds = expiration.toSeconds();
    }

    public UserResponse register(RegisterRequest request) {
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

    public TokenResponse login(LoginRequest request, String clientIp) {
        String email = normalize(request.email());
        rateLimiter.ensureLoginAllowed(email, clientIp);

        Optional<User> user = users.findByEmail(email);
        String passwordHash = user.map(User::getPasswordHash).orElse(timingSafeDummyHash);
        boolean passwordMatches = passwordEncoder.matches(request.password(), passwordHash);

        if (user.isEmpty() || !passwordMatches) {
            rateLimiter.recordLoginFailure(email, clientIp);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "E-mail ou senha inválidos.");
        }

        rateLimiter.clearLoginAccountFailures(email);
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .subject(user.get().getId().toString())
                .issuedAt(now)
                .expiresAt(now.plusSeconds(expirationSeconds))
                .build();

        String token = jwtEncoder.encode(JwtEncoderParameters.from(
                JwsHeader.with(MacAlgorithm.HS256).build(),
                claims
        )).getTokenValue();

        return new TokenResponse(token, "Bearer", expirationSeconds);
    }

    public UserResponse findById(Long id) {
        return users.findById(id)
                .map(UserResponse::from)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));
    }

    private static String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
