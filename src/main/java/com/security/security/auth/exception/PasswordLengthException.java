package com.security.security.auth.exception;

public class PasswordLengthException extends RuntimeException {

	public PasswordLengthException() {
		super("Password must not exceed 72 UTF-8 bytes");
	}
}
