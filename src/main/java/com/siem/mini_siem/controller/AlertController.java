package com.siem.mini_siem.controller;

import com.siem.mini_siem.entity.Alert;
import com.siem.mini_siem.service.AlertService;
import com.siem.mini_siem.service.AuditLogService;

import jakarta.servlet.http.HttpSession;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;

import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private final AlertService alertService;

    private final AuditLogService auditLogService;


    public AlertController(
            AlertService alertService,
            AuditLogService auditLogService) {

        this.alertService =
                alertService;

        this.auditLogService =
                auditLogService;
    }


    // =========================================================
    // ALL ALERTS
    // =========================================================

    @GetMapping
    public List<Alert> getAllAlerts() {

        return alertService.getAllAlerts();
    }


    // =========================================================
    // UNAUTHORIZED ACCESS COUNT
    // =========================================================

    @GetMapping("/unauthorized-count")
    public long getUnauthorizedAccessCount() {

        return alertService
                .getUnauthorizedAccessCount();
    }


    // =========================================================
    // GET ALERT BY ID
    // =========================================================

    @GetMapping("/{id}")
    public Alert getAlertById(
            @PathVariable Long id
    ) {

        return alertService.getAlertById(id);
    }


    // =========================================================
    // UPDATE ALERT STATUS
    // =========================================================

    @PatchMapping("/{id}/status")
    public Alert updateStatus(
            @PathVariable Long id,
            @RequestParam String status,
            HttpSession session
    ) {

        // -----------------------------------------------------
        // Get current username from session
        // -----------------------------------------------------

        String username =
                (String) session.getAttribute(
                        "username"
                );


        // -----------------------------------------------------
        // Get existing alert
        // -----------------------------------------------------

        Alert existingAlert =
                alertService.getAlertById(id);


        // -----------------------------------------------------
        // Update alert status
        // -----------------------------------------------------

        Alert updatedAlert =
                alertService.updateAlertStatus(
                        id,
                        status
                );


        // -----------------------------------------------------
        // Create alert-specific audit log
        // -----------------------------------------------------

        if ("RESOLVED".equalsIgnoreCase(status)) {

            auditLogService.log(
                    username,
                    "ALERT_RESOLVED",
                    id,
                    "Alert ID "
                            + id
                            + " was resolved"
            );
        }


        return updatedAlert;
    }


    // =========================================================
    // DELETE ALERT
    // =========================================================

    @DeleteMapping("/{id}")
    public String deleteAlert(
            @PathVariable Long id
    ) {

        alertService.deleteAlert(id);

        return "Alert deleted successfully";
    }


    // =========================================================
    // SEARCH ALERTS
    // =========================================================

    @GetMapping("/search")
    public Page<Alert> searchAlerts(

            @RequestParam(required = false)
            String sourceIp,

            @RequestParam(required = false)
            String severity,

            @RequestParam(required = false)
            String status,

            @RequestParam(required = false)
            String alertType,

            @RequestParam(defaultValue = "0")
            int page,

            @RequestParam(defaultValue = "10")
            int size,

            @RequestParam(defaultValue = "timestamp")
            String sortBy,

            @RequestParam(defaultValue = "desc")
            String direction

    ) {

        Sort sort;


        if (direction.equalsIgnoreCase("asc")) {

            sort =
                    Sort.by(sortBy)
                            .ascending();

        } else {

            sort =
                    Sort.by(sortBy)
                            .descending();
        }


        Pageable pageable =
                PageRequest.of(
                        page,
                        size,
                        sort
                );


        return alertService.searchAlerts(
                sourceIp,
                severity,
                status,
                alertType,
                pageable
        );
    }
}

