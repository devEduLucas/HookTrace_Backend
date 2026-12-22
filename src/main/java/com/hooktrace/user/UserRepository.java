package com.hooktrace.user;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface UserRepository extends JpaRepository<User, Long> {

    @Query("select user.id from User user where user.email = :email")
    Optional<Long> findIdByEmail(@Param("email") String email);

    /**
     * Keeps the pessimistic row lock while avoiding Hibernate's generated
     * "FOR UPDATE OF <alias>" syntax, which older TiDB versions cannot resolve.
     * Callers must execute this query inside an active transaction.
     */
    @Query(value = "SELECT * FROM users WHERE id = :id FOR UPDATE", nativeQuery = true)
    Optional<User> findByIdForUpdate(@Param("id") Long id);
}
