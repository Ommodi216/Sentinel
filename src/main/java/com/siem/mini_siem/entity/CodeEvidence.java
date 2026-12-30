package com.siem.mini_siem.entity;

import jakarta.persistence.*;

@Entity
@Table(name = "code_evidence")
public class CodeEvidence {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(columnDefinition = "TEXT")
    private String originalCode;

    @Column(columnDefinition = "TEXT")
    private String suspiciousCode;

    private String filePath;

    private String language;

    private String evidenceSource;

    private String hashBefore;

    private String hashAfter;

    public CodeEvidence() {
    }

    public Long getId() {
        return id;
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

    public String getFilePath() {
        return filePath;
    }

    public void setFilePath(String filePath) {
        this.filePath = filePath;
    }

    public String getLanguage() {
        return language;
    }

    public void setLanguage(String language) {
        this.language = language;
    }

    public String getEvidenceSource() {
        return evidenceSource;
    }

    public void setEvidenceSource(String evidenceSource) {
        this.evidenceSource = evidenceSource;
    }

    public String getHashBefore() {
        return hashBefore;
    }

    public void setHashBefore(String hashBefore) {
        this.hashBefore = hashBefore;
    }

    public String getHashAfter() {
        return hashAfter;
    }

    public void setHashAfter(String hashAfter) {
        this.hashAfter = hashAfter;
    }
}
