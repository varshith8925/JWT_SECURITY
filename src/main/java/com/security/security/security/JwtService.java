package com.security.security.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import java.time.Instant;
import java.util.Date;
import javax.crypto.SecretKey;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {

	private final SecretKey signingKey;
	private final long expirationMs;

	public JwtService(
			@Value("${security.jwt.secret}") String secret,
			@Value("${security.jwt.expiration-ms}") long expirationMs) {
		this.signingKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secret));
		if (expirationMs <= 0) {
			throw new IllegalArgumentException("JWT expiration must be greater than zero");
		}
		this.expirationMs = expirationMs;
	}

	public String generateToken(String username) {
		Instant issuedAt = Instant.now();
		return Jwts.builder()
				.subject(username)
				.issuedAt(Date.from(issuedAt))
				.expiration(Date.from(issuedAt.plusMillis(expirationMs)))
				.signWith(signingKey)
				.compact();
	}

	public long getExpirationMs() {
		return expirationMs;
	}

	public String extractUsername(String token) {
		return claims(token).getSubject();
	}

	private Claims claims(String token) {
		return Jwts.parser()
				.verifyWith(signingKey)
				.build()
				.parseSignedClaims(token)
				.getPayload();
	}
}
