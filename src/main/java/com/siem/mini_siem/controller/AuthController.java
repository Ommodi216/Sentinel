package com.siem.mini_siem.controller;

import com.siem.mini_siem.entity.User;
import com.siem.mini_siem.service.AuthService;
import com.siem.mini_siem.service.AuditLogService;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@CrossOrigin
public class AuthController {

    private final AuthService authService;

    private final AuditLogService auditLogService;

    public AuthController(
            AuthService authService,
            AuditLogService auditLogService) {

        this.authService =
                authService;

        this.auditLogService =
                auditLogService;
    }

    /*
     * SIGNUP
     */
    @PostMapping("/signup")
    public ResponseEntity<?> signup(
            @RequestBody User user) {

        try {

            User savedUser =
                    authService.signup(user);

            Map<String, Object> response =
                    new HashMap<>();

            response.put(
                    "message",
                    "Signup successful"
            );

            response.put(
                    "id",
                    savedUser.getId()
            );

            response.put(
                    "name",
                    savedUser.getName()
            );

            response.put(
                    "email",
                    savedUser.getEmail()
            );

            response.put(
                    "username",
                    savedUser.getUsername()
            );

            response.put(
                    "role",
                    savedUser.getRole()
            );

            return ResponseEntity.ok(
                    response
            );

        } catch (RuntimeException e) {

            Map<String, String> response =
                    new HashMap<>();

            response.put(
                    "message",
                    e.getMessage()
            );

            return ResponseEntity
                    .badRequest()
                    .body(response);
        }
    }

    /*
     * LOGIN
     */
    @PostMapping("/login")
    public ResponseEntity<?> login(
            @RequestBody Map<String, String> request,
            HttpSession session) {

        try {

            String username =
                    request.get("username");

            String password =
                    request.get("password");

            User user =
                    authService.login(
                            username,
                            password
                    );

            /*
             * CREATE SESSION
             */
            session.setAttribute(
                    "userId",
                    user.getId()
            );

            session.setAttribute(
                    "username",
                    user.getUsername()
            );

            session.setAttribute(
                    "role",
                    user.getRole()
            );

            /*
             * AUDIT LOGIN
             */
            auditLogService.log(
                    user.getUsername(),
                    "LOGIN",
                    "User logged in successfully"
            );

            Map<String, Object> response =
                    new HashMap<>();

            response.put(
                    "message",
                    "Login successful"
            );

            response.put(
                    "id",
                    user.getId()
            );

            response.put(
                    "name",
                    user.getName()
            );

            response.put(
                    "email",
                    user.getEmail()
            );

            response.put(
                    "username",
                    user.getUsername()
            );

            response.put(
                    "role",
                    user.getRole()
            );

            return ResponseEntity.ok(
                    response
            );

        } catch (RuntimeException e) {

            Map<String, String> response =
                    new HashMap<>();

            response.put(
                    "message",
                    e.getMessage()
            );

            return ResponseEntity
                    .status(401)
                    .body(response);
        }
    }

    /*
     * CURRENT USER
     */
    @GetMapping("/me")
    public ResponseEntity<?> currentUser(
            HttpSession session) {

        Object userId =
                session.getAttribute(
                        "userId"
                );

        if (userId == null) {

            Map<String, String> response =
                    new HashMap<>();

            response.put(
                    "message",
                    "Not logged in"
            );

            return ResponseEntity
                    .status(401)
                    .body(response);
        }

        Map<String, Object> response =
                new HashMap<>();

        response.put(
                "userId",
                session.getAttribute("userId")
        );

        response.put(
                "username",
                session.getAttribute("username")
        );

        response.put(
                "role",
                session.getAttribute("role")
        );

        return ResponseEntity.ok(
                response
        );
    }

    /*
     * LOGOUT
     */
    @PostMapping("/logout")
    public ResponseEntity<?> logout(
            HttpSession session) {

        String username =
                (String) session.getAttribute(
                        "username"
                );

        /*
         * AUDIT LOGOUT BEFORE
         * INVALIDATING SESSION
         */
        if (username != null) {

            auditLogService.log(
                    username,
                    "LOGOUT",
                    "User logged out"
            );
        }

        session.invalidate();

        Map<String, String> response =
                new HashMap<>();

        response.put(
                "message",
                "Logout successful"
        );

        return ResponseEntity.ok(
                response
        );
    }
}