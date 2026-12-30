package com.siem.mini_siem.service;

import com.siem.mini_siem.entity.CodeEvidence;
import com.siem.mini_siem.repository.CodeEvidenceRepository;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;

@Service
public class CodeEvidenceService {

    private final CodeEvidenceRepository codeEvidenceRepository;


    public CodeEvidenceService(
            CodeEvidenceRepository codeEvidenceRepository
    ) {
        this.codeEvidenceRepository =
                codeEvidenceRepository;
    }


    // =========================================================
    // CREATE CODE EVIDENCE
    // =========================================================

    public CodeEvidence createEvidence(
            String originalCode,
            String suspiciousCode,
            String filePath,
            String language,
            String evidenceSource,
            String hashBefore,
            String hashAfter
    ) {

        CodeEvidence evidence =
                new CodeEvidence();


        // -----------------------------------------------------
        // Store code
        // -----------------------------------------------------

        evidence.setOriginalCode(
                originalCode
        );

        evidence.setSuspiciousCode(
                suspiciousCode
        );


        // -----------------------------------------------------
        // Store metadata
        // -----------------------------------------------------

        evidence.setFilePath(
                filePath
        );

        evidence.setLanguage(
                language
        );

        evidence.setEvidenceSource(
                evidenceSource
        );


        // -----------------------------------------------------
        // Generate SHA-256 hashes automatically
        // -----------------------------------------------------

        String calculatedHashBefore =
                hashBefore != null
                        ? hashBefore
                        : calculateSha256(originalCode);


        String calculatedHashAfter =
                hashAfter != null
                        ? hashAfter
                        : calculateSha256(suspiciousCode);


        evidence.setHashBefore(
                calculatedHashBefore
        );

        evidence.setHashAfter(
                calculatedHashAfter
        );


        // -----------------------------------------------------
        // Save evidence
        // -----------------------------------------------------

        return codeEvidenceRepository.save(
                evidence
        );
    }


    // =========================================================
    // SHA-256 HASH GENERATOR
    // =========================================================

    private String calculateSha256(
            String code
    ) {

        if (code == null) {

            return null;
        }


        try {

            MessageDigest digest =
                    MessageDigest.getInstance(
                            "SHA-256"
                    );


            byte[] hash =
                    digest.digest(
                            code.getBytes(
                                    StandardCharsets.UTF_8
                            )
                    );


            StringBuilder hexString =
                    new StringBuilder();


            for (byte b : hash) {

                String hex =
                        Integer.toHexString(
                                0xff & b
                        );


                if (hex.length() == 1) {

                    hexString.append('0');
                }


                hexString.append(hex);
            }


            return hexString.toString();


        } catch (NoSuchAlgorithmException e) {

            throw new RuntimeException(
                    "SHA-256 algorithm not available",
                    e
            );
        }
    }


// =========================================================
// VERIFY CODE INTEGRITY
// =========================================================

    public boolean verifyIntegrity(
            CodeEvidence evidence
    ) {

        if (evidence == null) {
            return false;
        }

        if (evidence.getOriginalCode() == null ||
                evidence.getSuspiciousCode() == null) {

            return false;
        }

        String currentHashBefore =
                calculateSha256(
                        evidence.getOriginalCode()
                );

        String currentHashAfter =
                calculateSha256(
                        evidence.getSuspiciousCode()
                );

        return currentHashBefore.equals(
                evidence.getHashBefore()
        )
                &&
                currentHashAfter.equals(
                        evidence.getHashAfter()
                );
    }



    // =========================================================
    // GET EVIDENCE BY ID
    // =========================================================

    public CodeEvidence getEvidenceById(
            Long id
    ) {

        return codeEvidenceRepository
                .findById(id)
                .orElseThrow(() ->
                        new RuntimeException(
                                "Code evidence not found"
                        )
                );
    }


    // =========================================================
    // GET ALL EVIDENCE
    // =========================================================

    public List<CodeEvidence> getAllEvidence() {

        return codeEvidenceRepository.findAll();
    }


    // =========================================================
    // DELETE EVIDENCE
    // =========================================================

    public void deleteEvidence(
            Long id
    ) {

        if (!codeEvidenceRepository.existsById(id)) {

            throw new RuntimeException(
                    "Code evidence not found"
            );
        }


        codeEvidenceRepository.deleteById(
                id
        );
    }
}

