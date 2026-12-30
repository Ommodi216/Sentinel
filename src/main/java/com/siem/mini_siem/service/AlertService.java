package com.siem.mini_siem.service;

import com.siem.mini_siem.entity.Alert;
import com.siem.mini_siem.entity.CodeEvidence;
import com.siem.mini_siem.repository.AlertRepository;
import com.siem.mini_siem.specification.AlertSpecification;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

@Service
public class AlertService {

    private final AlertRepository alertRepository;
    private final CodeEvidenceService codeEvidenceService;

    public AlertService(
            AlertRepository alertRepository,
            CodeEvidenceService codeEvidenceService
    ) {
        this.alertRepository =
                alertRepository;

        this.codeEvidenceService =
                codeEvidenceService;
    }


    // ==========================================
    // CREATE NORMAL ALERT
    // ==========================================

    public Alert createAlert(
            String alertType,
            String sourceIp,
            String severity,
            String description
    ) {

        boolean alertAlreadyExists =
                alertRepository
                        .existsByAlertTypeAndSourceIpAndStatus(
                                alertType,
                                sourceIp,
                                "OPEN"
                        );

        if (alertAlreadyExists) {

            System.out.println(
                    "Alert already exists for IP: "
                            + sourceIp
            );

            return null;
        }

        Alert alert =
                new Alert();

        alert.setAlertType(
                alertType
        );

        alert.setSourceIp(
                sourceIp
        );

        alert.setSeverity(
                severity
        );

        alert.setRiskScore(
                calculateRiskScore(severity)
        );

        alert.setDescription(
                description
        );

        alert.setStatus(
                "OPEN"
        );

        alert.setTimestamp(
                LocalDateTime.now()
        );

        return alertRepository.save(
                alert
        );
    }


    // ==========================================
    // CREATE ALERT WITH CODE
    // ==========================================

    public Alert createAlert(
            String alertType,
            String sourceIp,
            String severity,
            String description,
            String originalCode,
            String suspiciousCode
    ) {

        boolean alertAlreadyExists =
                alertRepository
                        .existsByAlertTypeAndSourceIpAndStatus(
                                alertType,
                                sourceIp,
                                "OPEN"
                        );

        if (alertAlreadyExists) {

            System.out.println(
                    "Alert already exists for IP: "
                            + sourceIp
            );

            return null;
        }

        CodeEvidence codeEvidence =
                codeEvidenceService.createEvidence(
                        originalCode,
                        suspiciousCode,
                        null,
                        null,
                        "DETECTOR",
                        null,
                        null
                );

        Alert alert =
                new Alert();

        alert.setAlertType(
                alertType
        );

        alert.setSourceIp(
                sourceIp
        );

        alert.setSeverity(
                severity
        );

        alert.setRiskScore(
                calculateRiskScore(severity)
        );

        alert.setDescription(
                description
        );

        alert.setCodeEvidence(
                codeEvidence
        );

        alert.setOriginalCode(
                originalCode
        );

        alert.setSuspiciousCode(
                suspiciousCode
        );

        alert.setStatus(
                "OPEN"
        );

        alert.setTimestamp(
                LocalDateTime.now()
        );

        return alertRepository.save(
                alert
        );
    }


    // ==========================================
    // CREATE ALERT WITH FULL CODE EVIDENCE
    // ==========================================

    public Alert createAlertWithCodeEvidence(
            String alertType,
            String sourceIp,
            String severity,
            String description,
            String originalCode,
            String suspiciousCode,
            String filePath,
            String language,
            String evidenceSource
    ) {

        boolean alertAlreadyExists =
                alertRepository
                        .existsByAlertTypeAndSourceIpAndStatus(
                                alertType,
                                sourceIp,
                                "OPEN"
                        );

        if (alertAlreadyExists) {

            System.out.println(
                    "Alert already exists for IP: "
                            + sourceIp
            );

            return null;
        }

        CodeEvidence codeEvidence =
                codeEvidenceService.createEvidence(
                        originalCode,
                        suspiciousCode,
                        filePath,
                        language,
                        evidenceSource,
                        null,
                        null
                );

        Alert alert =
                new Alert();

        alert.setAlertType(
                alertType
        );

        alert.setSourceIp(
                sourceIp
        );

        alert.setSeverity(
                severity
        );

        alert.setRiskScore(
                calculateRiskScore(severity)
        );

        alert.setDescription(
                description
        );

        alert.setCodeEvidence(
                codeEvidence
        );

        alert.setOriginalCode(
                originalCode
        );

        alert.setSuspiciousCode(
                suspiciousCode
        );

        alert.setStatus(
                "OPEN"
        );

        alert.setTimestamp(
                LocalDateTime.now()
        );

        return alertRepository.save(
                alert
        );
    }


    // ==========================================
    // CODE EVIDENCE → ALERT MAPPING
    // ==========================================

    public Alert getAlertByCodeEvidenceId(
            Long codeEvidenceId
    ) {

        return alertRepository
                .findByCodeEvidenceId(
                        codeEvidenceId
                );
    }


    // ==========================================
    // RISK SCORE
    // ==========================================

    private int calculateRiskScore(
            String severity
    ) {

        if (severity == null) {
            return 0;
        }

        return switch (
                severity.toUpperCase()
                ) {

            case "LOW" ->
                    25;

            case "MEDIUM" ->
                    50;

            case "HIGH" ->
                    75;

            case "CRITICAL" ->
                    100;

            default ->
                    0;
        };
    }


    // ==========================================
    // GET ALL ALERTS
    // ==========================================

    public List<Alert> getAllAlerts() {

        return alertRepository
                .findAll();
    }


    // ==========================================
    // UNAUTHORIZED ACCESS COUNT
    // ==========================================

    public long getUnauthorizedAccessCount() {

        return alertRepository
                .countByAlertType(
                        "UNAUTHORIZED_ACCESS"
                );
    }


    // ==========================================
    // SEARCH / FILTER ALERTS
    // ==========================================

    public Page<Alert> searchAlerts(
            String sourceIp,
            String severity,
            String status,
            String alertType,
            Pageable pageable
    ) {

        return alertRepository.findAll(
                AlertSpecification.filter(
                        sourceIp,
                        severity,
                        status,
                        alertType
                ),
                pageable
        );
    }


    // ==========================================
    // GET ALERT BY ID
    // ==========================================

    public Alert getAlertById(
            Long id
    ) {

        return alertRepository
                .findById(id)
                .orElseThrow(() ->
                        new RuntimeException(
                                "Alert not found"
                        )
                );
    }


    // ==========================================
    // UPDATE ALERT STATUS
    // ==========================================

    public Alert updateAlertStatus(
            Long id,
            String status
    ) {

        Alert alert =
                alertRepository
                        .findById(id)
                        .orElseThrow(() ->
                                new RuntimeException(
                                        "Alert not found"
                                )
                        );

        alert.setStatus(
                status
        );

        return alertRepository.save(
                alert
        );
    }


    // ==========================================
    // DELETE ALERT
    // ==========================================

    public void deleteAlert(
            Long id
    ) {

        if (!alertRepository.existsById(id)) {

            throw new RuntimeException(
                    "Alert not found"
            );
        }

        alertRepository.deleteById(
                id
        );
    }
}
