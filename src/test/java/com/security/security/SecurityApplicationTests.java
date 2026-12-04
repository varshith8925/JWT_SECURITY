package com.security.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.security.security.auth.dto.SignInRequest;
import com.security.security.auth.dto.SignInResponse;
import com.security.security.auth.dto.SignUpRequest;
import com.security.security.auth.dto.SignUpResponse;
import com.security.security.auth.entity.UserAccount;
import com.security.security.auth.enums.UserStatus;
import com.security.security.auth.exception.DuplicateUsernameException;
import com.security.security.auth.exception.InvalidCredentialsException;
import com.security.security.auth.repository.UserRepository;
import com.security.security.auth.service.AuthService;
import com.security.security.security.JwtService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
		"spring.datasource.url=jdbc:h2:mem:security-test;DB_CLOSE_DELAY=-1",
		"spring.datasource.driver-class-name=org.h2.Driver",
		"spring.datasource.username=sa",
		"spring.datasource.password=",
		"spring.jpa.database-platform=org.hibernate.dialect.H2Dialect",
		"security.jwt.secret=VGhpc0lzQU5vdEFjdHVhbFNlY3JldEtleUZvclRlc3RzIQ==",
		"security.cookie.secure=false"
})
class SecurityApplicationTests {

	@Autowired
	private AuthService authService;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private JwtService jwtService;

	@Autowired
	private MockMvc mockMvc;

	@BeforeEach
	void clearAccounts() {
		userRepository.deleteAll();
	}

	@Test
	void contextLoads() {
	}

	@Test
	void signupStoresHashedPasswordAndSigninRetrievesAccount() {
		SignUpResponse signup = authService.signUp(new SignUpRequest("alice", "strong-pass-123"));
		UserAccount savedAccount = userRepository.findByUsername("alice").orElseThrow();

		assertEquals(UserStatus.ACTIVE, signup.status());
		assertNotEquals("strong-pass-123", savedAccount.getPasswordHash());

		SignInResponse signin = authService.signIn(new SignInRequest("alice", "strong-pass-123"));
		assertEquals("alice", signin.username());
		assertEquals(UserStatus.ACTIVE, signin.status());
	}

	@Test
	void signupRejectsDuplicateUsername() {
		authService.signUp(new SignUpRequest("alice", "strong-pass-123"));

		assertThrows(
				DuplicateUsernameException.class,
				() -> authService.signUp(new SignUpRequest("alice", "another-pass-123")));
	}

	@Test
	void signinRejectsIncorrectPassword() {
		authService.signUp(new SignUpRequest("alice", "strong-pass-123"));

		assertThrows(
				InvalidCredentialsException.class,
				() -> authService.signIn(new SignInRequest("alice", "wrong-pass-123")));
	}

	@Test
	void signupAndSigninSetAuthCookieAndProtectedEndpointAcceptsIt() throws Exception {
		mockMvc.perform(post("/api/auth/signup")
						.contentType(APPLICATION_JSON)
						.content("{\"username\":\"alice\",\"password\":\"strong-pass-123\"}"))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.password").doesNotExist());

		var signinResult = mockMvc.perform(post("/api/auth/signin")
						.contentType(APPLICATION_JSON)
						.content("{\"username\":\"alice\",\"password\":\"strong-pass-123\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.username").value("alice"))
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.accessToken").doesNotExist())
				.andReturn();

		String setCookie = signinResult.getResponse().getHeader("Set-Cookie");
		assertNotNull(setCookie);
		assertTrue(setCookie.contains("HttpOnly"));
		String token = setCookie.substring(setCookie.indexOf('=') + 1, setCookie.indexOf(';'));
		assertEquals("alice", jwtService.extractUsername(token));

		mockMvc.perform(get("/api/protected").cookie(new Cookie("AUTH_TOKEN", token)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.username").value("alice"))
				.andExpect(jsonPath("$.message").value("Authenticated"));
	}

	@Test
	void protectedEndpointRejectsMissingOrInvalidCookie() throws Exception {
		mockMvc.perform(get("/api/protected"))
				.andExpect(status().isUnauthorized());

		mockMvc.perform(get("/api/protected").cookie(new Cookie("AUTH_TOKEN", "invalid")))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void authEndpointsReturnConflictUnauthorizedAndBadRequestStatuses() throws Exception {
		authService.signUp(new SignUpRequest("alice", "strong-pass-123"));

		mockMvc.perform(post("/api/auth/signup")
						.contentType(APPLICATION_JSON)
						.content("{\"username\":\"alice\",\"password\":\"another-pass-123\"}"))
				.andExpect(status().isConflict());

		mockMvc.perform(post("/api/auth/signin")
						.contentType(APPLICATION_JSON)
						.content("{\"username\":\"alice\",\"password\":\"wrong-pass-123\"}"))
				.andExpect(status().isUnauthorized());

		mockMvc.perform(post("/api/auth/signup")
						.contentType(APPLICATION_JSON)
						.content("{\"username\":\"\",\"password\":\"short\"}"))
				.andExpect(status().isBadRequest());
	}

}
