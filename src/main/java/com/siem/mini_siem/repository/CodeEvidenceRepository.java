package com.siem.mini_siem.repository;

import com.siem.mini_siem.entity.CodeEvidence;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface CodeEvidenceRepository
        extends JpaRepository<CodeEvidence, Long> {
}

