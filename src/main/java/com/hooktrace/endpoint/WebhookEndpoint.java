package com.hooktrace.endpoint;

import java.time.Instant;
import com.hooktrace.user.User;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.hibernate.annotations.UpdateTimestamp;

@Entity
@Table(name = "webhook_endpoints")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class WebhookEndpoint {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(nullable = false, length = 120)
    private String name;

    @Column(length = 500)
    private String description;

    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "public_token_hash", nullable = false, unique = true, columnDefinition = "BINARY(32)")
    private byte[] publicTokenHash;

    @Column(name = "is_active", nullable = false)
    private boolean active = true;

    @Column(name = "destination_url", length = 2048)
    private String destinationUrl;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false, columnDefinition = "DATETIME(6)")
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false, columnDefinition = "DATETIME(6)")
    private Instant updatedAt;

    public WebhookEndpoint(User user, String name, String description, byte[] publicTokenHash) {
        this.user = user;
        this.name = name;
        this.description = description;
        this.publicTokenHash = publicTokenHash.clone();
    }

    public void changePublicTokenHash(byte[] publicTokenHash) {
        this.publicTokenHash = publicTokenHash.clone();
    }

    public void setDestinationUrl(String destinationUrl) {
        this.destinationUrl = destinationUrl;
    }

    public void update(String name, String description, boolean active) {
        this.name = name;
        this.description = description;
        this.active = active;
    }
}
