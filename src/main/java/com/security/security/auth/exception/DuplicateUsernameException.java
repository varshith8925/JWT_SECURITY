package com.security.security.auth.exception;

public class DuplicateUsernameException extends RuntimeException {

	public DuplicateUsernameException() {
		super("Username is already taken");
	}
}
