package com.siem.mini_siem.service;

import com.siem.mini_siem.entity.AuditLog;
import com.siem.mini_siem.repository.AuditLogRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;


    public AuditLogService(
            AuditLogRepository auditLogRepository) {

        this.auditLogRepository =
                auditLogRepository;
    }


    // =========================================================
    // CREATE AUDIT LOG
    // =========================================================

    /*
     * Existing method.
     *
     * Kept unchanged so that all existing
     * audit logging calls continue to work.
     */

    public AuditLog log(
            String username,
            String action,
            String description) {

        AuditLog auditLog =
                new AuditLog(
                        username,
                        action,
                        description
                );

        return auditLogRepository.save(
                auditLog
        );
    }


    // =========================================================
    // CREATE ALERT-SPECIFIC AUDIT LOG
    // =========================================================

    /*
     * Existing method.
     *
     * Stores the Alert ID along with
     * the audit event.
     */

    public AuditLog log(
            String username,
            String action,
            Long alertId,
            String description) {

        AuditLog auditLog =
                new AuditLog(
                        username,
                        action,
                        alertId,
                        description
                );

        return auditLogRepository.save(
                auditLog
        );
    }


    // =========================================================
    // GET ALL AUDIT LOGS - PAGINATED
    // =========================================================

    /*
     * Get audit logs page by page.
     * Latest logs first.
     */

    public Page<AuditLog> getAllLogs(
            Pageable pageable) {

        return auditLogRepository
                .findAllByOrderByTimestampDesc(
                        pageable
                );
    }


    // =========================================================
    // GET LOGS BY USERNAME
    // =========================================================

    /*
     * Get logs for a specific user.
     */

    public List<AuditLog> getLogsByUsername(
            String username) {

        return auditLogRepository
                .findByUsernameOrderByTimestampDesc(
                        username
                );
    }


    // =========================================================
    // GET LOGS BY ALERT ID
    // =========================================================

    /*
     * Get investigation history for
     * a specific alert.
     */

    public List<AuditLog> getLogsByAlertId(
            Long alertId) {

        return auditLogRepository
                .findByAlertIdOrderByTimestampDesc(
                        alertId
                );
    }
}