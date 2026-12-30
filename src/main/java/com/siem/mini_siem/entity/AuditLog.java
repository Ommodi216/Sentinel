package com.siem.mini_siem.entity;

import jakarta.persistence.*;

import java.time.LocalDateTime;

@Entity
@Table(name = "audit_logs")
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;


    // =========================================================
    // USER INFORMATION
    // =========================================================

    @Column(nullable = false)
    private String username;


    // =========================================================
    // ACTION
    // =========================================================

    @Column(nullable = false)
    private String action;


    // =========================================================
    // ALERT REFERENCE
    // =========================================================

    /*
     * Stores the Alert ID associated with
     * this audit event.
     *
     * Example:
     *
     * Alert ID = 15
     *
     * Audit actions:
     *
     * CODE_INTEGRITY_VERIFIED
     * ALERT_RESOLVED
     *
     * can both be linked to Alert 15.
     */

    private Long alertId;


    // =========================================================
    // DESCRIPTION
    // =========================================================

    @Column(length = 1000)
    private String description;


    // =========================================================
    // TIMESTAMP
    // =========================================================

    @Column(nullable = false)
    private LocalDateTime timestamp;


    // =========================================================
    // DEFAULT CONSTRUCTOR
    // =========================================================

    public AuditLog() {
    }


    // =========================================================
    // EXISTING CONSTRUCTOR
    // =========================================================

    public AuditLog(
            String username,
            String action,
            String description) {

        this.username = username;

        this.action = action;

        this.description = description;

        this.timestamp =
                LocalDateTime.now();
    }


    // =========================================================
    // NEW CONSTRUCTOR
    // =========================================================

    public AuditLog(
            String username,
            String action,
            Long alertId,
            String description) {

        this.username = username;

        this.action = action;

        this.alertId = alertId;

        this.description = description;

        this.timestamp =
                LocalDateTime.now();
    }


    // =========================================================
    // GETTERS / SETTERS
    // =========================================================

    public Long getId() {

        return id;
    }


    public void setId(Long id) {

        this.id = id;
    }


    public String getUsername() {

        return username;
    }


    public void setUsername(
            String username) {

        this.username = username;
    }


    public String getAction() {

        return action;
    }


    public void setAction(
            String action) {

        this.action = action;
    }


    public Long getAlertId() {

        return alertId;
    }


    public void setAlertId(
            Long alertId) {

        this.alertId = alertId;
    }


    public String getDescription() {

        return description;
    }


    public void setDescription(
            String description) {

        this.description = description;
    }


    public LocalDateTime getTimestamp() {

        return timestamp;
    }


    public void setTimestamp(
            LocalDateTime timestamp) {

        this.timestamp = timestamp;
    }
}

