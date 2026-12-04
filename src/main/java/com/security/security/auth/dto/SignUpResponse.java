package com.security.security.auth.dto;

import com.security.security.auth.enums.UserStatus;

public record SignUpResponse(Long id, String username, UserStatus status) {
}
