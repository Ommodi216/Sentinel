 package com.siem.mini_siem.controller;

import com.siem.mini_siem.entity.Alert;
import com.siem.mini_siem.entity.CodeEvidence;
import com.siem.mini_siem.service.AlertService;
import com.siem.mini_siem.service.AuditLogService;
import com.siem.mini_siem.service.CodeEvidenceService;

import jakarta.servlet.http.HttpSession;

import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/code-evidence")
public class CodeEvidenceController {

    private final CodeEvidenceService codeEvidenceService;
    private final AuditLogService auditLogService;
    private final AlertService alertService;

    public CodeEvidenceController(
            CodeEvidenceService codeEvidenceService,
            AuditLogService auditLogService,
            AlertService alertService
    ) {

        this.codeEvidenceService =
                codeEvidenceService;

        this.auditLogService =
                auditLogService;

        this.alertService =
                alertService;
    }


    // ==========================================
    // GET ALL CODE EVIDENCE
    // ==========================================

    @GetMapping
    public List<CodeEvidence> getAllEvidence() {

        return codeEvidenceService
                .getAllEvidence();
    }


    // ==========================================
    // GET CODE EVIDENCE BY ID
    // ==========================================

    @GetMapping("/{id}")
    public CodeEvidence getEvidenceById(
            @PathVariable Long id
    ) {

        return codeEvidenceService
                .getEvidenceById(id);
    }


    // ==========================================
    // VERIFY CODE INTEGRITY
    // ==========================================

    @GetMapping("/{id}/verify")
    public String verifyIntegrity(
            @PathVariable Long id,
            HttpSession session
    ) {

        String username =
                (String) session.getAttribute(
                        "username"
                );


        // --------------------------------------
        // Get Code Evidence
        // --------------------------------------

        CodeEvidence evidence =
                codeEvidenceService
                        .getEvidenceById(id);


        // --------------------------------------
        // Find Related Alert
        // --------------------------------------

        Alert alert =
                alertService
                        .getAlertByCodeEvidenceId(id);


        Long alertId =
                alert != null
                        ? alert.getId()
                        : null;


        // --------------------------------------
        // Verify Hash Integrity
        // --------------------------------------

        boolean verified =
                codeEvidenceService
                        .verifyIntegrity(
                                evidence
                        );


        // --------------------------------------
        // Integrity Verified
        // --------------------------------------



        if (verified) {
            System.out.println(
                    "CODE INTEGRITY - alertId = " + alertId
            );

            auditLogService.log(
                    username,
                    "CODE_INTEGRITY_VERIFIED",
                    alertId,
                    "Code evidence ID "
                            + id
                            + " integrity verified"
            );

            return "HASH_VERIFIED";
        }


        // --------------------------------------
        // Integrity Modified
        // --------------------------------------

        auditLogService.log(
                username,
                "CODE_INTEGRITY_MODIFIED",
                alertId,
                "Code evidence ID "
                        + id
                        + " integrity verification failed"
        );

        return "CODE_MODIFIED";
    }


    // ==========================================
    // DELETE CODE EVIDENCE
    // ==========================================

    @DeleteMapping("/{id}")
    public String deleteEvidence(
            @PathVariable Long id
    ) {

        codeEvidenceService
                .deleteEvidence(id);

        return "Code evidence deleted successfully";
    }
}
