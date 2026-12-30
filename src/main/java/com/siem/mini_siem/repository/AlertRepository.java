package com.siem.mini_siem.repository;

import com.siem.mini_siem.entity.Alert;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface AlertRepository
        extends JpaRepository<Alert, Long>,
        JpaSpecificationExecutor<Alert> {


    // ==========================================
    // Duplicate OPEN alert check
    // ==========================================

    boolean existsByAlertTypeAndSourceIpAndStatus(
            String alertType,
            String sourceIp,
            String status
    );


    // ==========================================
    // Dashboard statistics
    // ==========================================

    long countByStatus(String status);

    long countBySeverity(String severity);

    long countByAlertType(String alertType);


    // ==========================================
    // Basic filtering
    // ==========================================

    List<Alert> findBySourceIpContainingIgnoreCase(
            String sourceIp
    );

    List<Alert> findBySeverity(
            String severity
    );

    List<Alert> findByStatus(
            String status
    );


    // ==========================================
    // Code Evidence → Alert mapping
    // ==========================================

    Alert findByCodeEvidenceId(
            Long codeEvidenceId
    );
}

