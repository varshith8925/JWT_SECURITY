package com.security.security.auth.dto;

import com.security.security.auth.enums.UserStatus;

public record SignInResponse(String username, UserStatus status) {
}
