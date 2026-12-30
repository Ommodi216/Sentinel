package com.siem.mini_siem.controller;

import com.siem.mini_siem.entity.AuditLog;
import com.siem.mini_siem.service.AuditLogService;
import jakarta.servlet.http.HttpSession;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/audit-logs")
@CrossOrigin
public class AuditLogController {

    private final AuditLogService auditLogService;

    public AuditLogController(
            AuditLogService auditLogService) {

        this.auditLogService =
                auditLogService;
    }

    /*
     * GET PAGINATED AUDIT LOGS
     * ADMIN ONLY
     *
     * Example:
     * /api/audit-logs?page=0&size=10
     */
    @GetMapping
    public ResponseEntity<?> getAllLogs(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size,
            HttpSession session) {

        String role =
                (String) session.getAttribute("role");

        if (!"ADMIN".equalsIgnoreCase(role)) {

            return ResponseEntity
                    .status(403)
                    .body(Map.of(
                            "message",
                            "Admin access required"
                    ));
        }

        Pageable pageable =
                PageRequest.of(page, size);

        Page<AuditLog> logs =
                auditLogService
                        .getAllLogs(pageable);

        return ResponseEntity.ok(logs);
    }

    /*
     * GET AUDIT LOGS BY USERNAME
     * ADMIN ONLY
     */
    @GetMapping("/user/{username}")
    public ResponseEntity<?> getLogsByUsername(
            @PathVariable String username,
            HttpSession session) {

        String role =
                (String) session.getAttribute("role");

        if (!"ADMIN".equalsIgnoreCase(role)) {

            return ResponseEntity
                    .status(403)
                    .body(Map.of(
                            "message",
                            "Admin access required"
                    ));
        }

        List<AuditLog> logs =
                auditLogService
                        .getLogsByUsername(username);

        return ResponseEntity.ok(logs);
    }
}