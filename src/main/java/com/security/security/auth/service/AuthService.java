package com.security.security.auth.service;

import com.security.security.auth.dto.SignInRequest;
import com.security.security.auth.dto.SignInResponse;
import com.security.security.auth.dto.SignUpRequest;
import com.security.security.auth.dto.SignUpResponse;
import com.security.security.auth.entity.UserAccount;
import com.security.security.auth.enums.UserStatus;
import com.security.security.auth.exception.DuplicateUsernameException;
import com.security.security.auth.exception.InvalidCredentialsException;
import com.security.security.auth.exception.PasswordLengthException;
import com.security.security.auth.repository.UserRepository;
import java.nio.charset.StandardCharsets;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;

	public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
		this.userRepository = userRepository;
		this.passwordEncoder = passwordEncoder;
	}

	@Transactional
	public SignUpResponse signUp(SignUpRequest request) {
		String username = request.username().trim();
		if (userRepository.existsByUsername(username)) {
			throw new DuplicateUsernameException();
		}
		validatePasswordLength(request.password());

		UserAccount account = new UserAccount(
				username,
				passwordEncoder.encode(request.password()),
				UserStatus.ACTIVE);
		try {
			UserAccount savedAccount = userRepository.saveAndFlush(account);
			return new SignUpResponse(savedAccount.getId(), savedAccount.getUsername(), savedAccount.getStatus());
		} catch (DataIntegrityViolationException exception) {
			throw new DuplicateUsernameException();
		}
	}

	@Transactional(readOnly = true)
	public SignInResponse signIn(SignInRequest request) {
		validatePasswordLength(request.password());
		String username = request.username().trim();
		UserAccount account = userRepository.findByUsername(username)
				.filter(user -> user.getStatus() == UserStatus.ACTIVE)
				.filter(user -> passwordEncoder.matches(request.password(), user.getPasswordHash()))
				.orElseThrow(InvalidCredentialsException::new);

		return new SignInResponse(
				account.getUsername(),
				account.getStatus());
	}

	private void validatePasswordLength(String password) {
		if (password.getBytes(StandardCharsets.UTF_8).length > 72) {
			throw new PasswordLengthException();
		}
	}
}
