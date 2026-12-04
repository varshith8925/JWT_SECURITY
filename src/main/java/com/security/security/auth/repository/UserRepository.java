package com.security.security.auth.repository;

import com.security.security.auth.entity.UserAccount;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRepository extends JpaRepository<UserAccount, Long> {

	boolean existsByUsername(String username);

	Optional<UserAccount> findByUsername(String username);
}
