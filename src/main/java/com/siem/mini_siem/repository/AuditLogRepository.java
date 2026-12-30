package com.siem.mini_siem.repository;

import com.siem.mini_siem.entity.AuditLog;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AuditLogRepository
        extends JpaRepository<AuditLog, Long> {


    // =========================================================
    // ALL AUDIT LOGS - NON PAGINATED
    // =========================================================

    /*
     * Existing method.
     *
     * Kept so that any existing code using
     * getAllLogs() does not break.
     */

    List<AuditLog>
    findAllByOrderByTimestampDesc();


    // =========================================================
    // ALL AUDIT LOGS - PAGINATED
    // =========================================================

    /*
     * Returns audit logs page by page.
     * Latest logs first.
     */

    Page<AuditLog>
    findAllByOrderByTimestampDesc(
            Pageable pageable
    );


    // =========================================================
    // AUDIT LOGS BY USER
    // =========================================================

    List<AuditLog>
    findByUsernameOrderByTimestampDesc(
            String username
    );


    // =========================================================
    // AUDIT LOGS BY ALERT
    // =========================================================

    /*
     * Returns all audit events associated
     * with a particular alert.
     */

    List<AuditLog>
    findByAlertIdOrderByTimestampDesc(
            Long alertId
    );
}