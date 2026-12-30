package com.siem.mini_siem.controller;

import com.siem.mini_siem.entity.User;
import com.siem.mini_siem.repository.UserRepository;
import com.siem.mini_siem.service.AuditLogService;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/users")
@CrossOrigin
public class UserController {

    private final UserRepository userRepository;

    private final AuditLogService auditLogService;

    public UserController(
            UserRepository userRepository,
            AuditLogService auditLogService) {

        this.userRepository =
                userRepository;

        this.auditLogService =
                auditLogService;
    }

    /*
     * GET ALL USERS
     * ADMIN ONLY
     */
    @GetMapping
    public ResponseEntity<?> getAllUsers(
            HttpSession session) {

        String role =
                (String) session.getAttribute(
                        "role"
                );

        if (!"ADMIN".equalsIgnoreCase(role)) {

            return ResponseEntity
                    .status(403)
                    .body(Map.of(
                            "message",
                            "Admin access required"
                    ));
        }

        List<User> users =
                userRepository.findAll();

        /*
         * Do NOT return passwords.
         */
        List<Map<String, Object>> response =
                new ArrayList<>();

        for (User user : users) {

            Map<String, Object> data =
                    new HashMap<>();

            data.put(
                    "id",
                    user.getId()
            );

            data.put(
                    "name",
                    user.getName()
            );

            data.put(
                    "email",
                    user.getEmail()
            );

            data.put(
                    "username",
                    user.getUsername()
            );

            data.put(
                    "role",
                    user.getRole()
            );

            data.put(
                    "createdAt",
                    user.getCreatedAt()
            );

            response.add(data);
        }

        return ResponseEntity.ok(
                response
        );
    }

    /*
     * UPDATE USER ROLE
     * ADMIN ONLY
     */
    @PatchMapping("/{id}/role")
    public ResponseEntity<?> updateRole(
            @PathVariable Long id,
            @RequestParam String role,
            HttpSession session) {

        String currentRole =
                (String) session.getAttribute(
                        "role"
                );

        if (!"ADMIN".equalsIgnoreCase(
                currentRole)) {

            return ResponseEntity
                    .status(403)
                    .body(Map.of(
                            "message",
                            "Admin access required"
                    ));
        }

        String newRole =
                role.toUpperCase();

        /*
         * Validate role
         */
        if (!newRole.equals("ADMIN")
                && !newRole.equals("ANALYST")
                && !newRole.equals("VIEWER")) {

            return ResponseEntity
                    .badRequest()
                    .body(Map.of(
                            "message",
                            "Invalid role"
                    ));
        }

        Optional<User> optionalUser =
                userRepository.findById(id);

        if (optionalUser.isEmpty()) {

            return ResponseEntity
                    .status(404)
                    .body(Map.of(
                            "message",
                            "User not found"
                    ));
        }

        User user =
                optionalUser.get();

        /*
         * Prevent admin from removing
         * their own ADMIN role.
         */
        Object currentUserId =
                session.getAttribute(
                        "userId"
                );

        if (currentUserId != null
                && Long.valueOf(
                currentUserId.toString()
        ).equals(id)
                && !newRole.equals("ADMIN")) {

            return ResponseEntity
                    .badRequest()
                    .body(Map.of(
                            "message",
                            "You cannot remove your own ADMIN role"
                    ));
        }

        /*
         * Store old role
         * before changing it.
         */
        String oldRole =
                user.getRole();

        /*
         * Update role
         */
        user.setRole(newRole);

        User updatedUser =
                userRepository.save(user);

        /*
         * AUDIT ROLE CHANGE
         */
        String adminUsername =
                (String) session.getAttribute(
                        "username"
                );

        auditLogService.log(
                adminUsername,
                "ROLE_CHANGED",
                "Changed role of user '"
                        + updatedUser.getUsername()
                        + "' from "
                        + oldRole
                        + " to "
                        + newRole
        );

        return ResponseEntity.ok(
                Map.of(
                        "message",
                        "Role updated successfully",

                        "id",
                        updatedUser.getId(),

                        "username",
                        updatedUser.getUsername(),

                        "role",
                        updatedUser.getRole()
                )
        );
    }
}