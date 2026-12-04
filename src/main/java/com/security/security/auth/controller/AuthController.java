package com.security.security.auth.controller;

import com.security.security.auth.dto.SignInRequest;
import com.security.security.auth.dto.SignInResponse;
import com.security.security.auth.dto.SignUpRequest;
import com.security.security.auth.dto.SignUpResponse;
import com.security.security.auth.service.AuthService;
import com.security.security.security.JwtService;
import jakarta.validation.Valid;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

	private final AuthService authService;
	private final JwtService jwtService;
	private final boolean secureCookie;

	public AuthController(
			AuthService authService,
			JwtService jwtService,
			@Value("${security.cookie.secure:true}") boolean secureCookie) {
		this.authService = authService;
		this.jwtService = jwtService;
		this.secureCookie = secureCookie;
	}

	@PostMapping("/signup")
	public ResponseEntity<SignUpResponse> signUp(@Valid @RequestBody SignUpRequest request) {
		return ResponseEntity.status(HttpStatus.CREATED).body(authService.signUp(request));
	}

	@PostMapping("/signin")
	public ResponseEntity<SignInResponse> signIn(@Valid @RequestBody SignInRequest request) {
		SignInResponse response = authService.signIn(request);
		ResponseCookie authCookie = ResponseCookie.from("AUTH_TOKEN", jwtService.generateToken(response.username()))
				.httpOnly(true)
				.secure(secureCookie)
				.path("/")
				.sameSite("Strict")
				.maxAge(Duration.ofMillis(jwtService.getExpirationMs()))
				.build();
		return ResponseEntity.ok()
				.header(HttpHeaders.SET_COOKIE, authCookie.toString())
				.body(response);
	}
}
