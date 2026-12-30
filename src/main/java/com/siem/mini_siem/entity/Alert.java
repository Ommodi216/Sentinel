package com.siem.mini_siem.entity;

import jakarta.persistence.*;

import java.time.LocalDateTime;

@Entity
@Table(name = "alerts")
public class Alert {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String alertType;

    private String sourceIp;

    private String severity;

    private Integer riskScore;

    private String description;

    /*
     * Code evidence associated with this alert.
     *
     * An alert may or may not have code evidence.
     */
    @OneToOne(
            cascade = CascadeType.ALL,
            fetch = FetchType.LAZY
    )
    @JoinColumn(name = "code_evidence_id")
    private CodeEvidence codeEvidence;

    private String originalCode;

    private String suspiciousCode;

    private String status;

    private LocalDateTime timestamp;


    public Alert() {
    }


    public Long getId() {
        return id;
    }


    public String getAlertType() {
        return alertType;
    }

    public void setAlertType(String alertType) {
        this.alertType = alertType;
    }


    public String getSourceIp() {
        return sourceIp;
    }

    public void setSourceIp(String sourceIp) {
        this.sourceIp = sourceIp;
    }


    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }


    public Integer getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(Integer riskScore) {
        this.riskScore = riskScore;
    }


    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }


    public CodeEvidence getCodeEvidence() {
        return codeEvidence;
    }

    public void setCodeEvidence(CodeEvidence codeEvidence) {
        this.codeEvidence = codeEvidence;
    }


    public String getOriginalCode() {
        return originalCode;
    }

    public void setOriginalCode(String originalCode) {
        this.originalCode = originalCode;
    }


    public String getSuspiciousCode() {
        return suspiciousCode;
    }

    public void setSuspiciousCode(String suspiciousCode) {
        this.suspiciousCode = suspiciousCode;
    }


    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }


    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(LocalDateTime timestamp) {
        this.timestamp = timestamp;
    }
}

