package com.siem.mini_siem.repository;

import com.siem.mini_siem.entity.SuspiciousIp;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface SuspiciousIpRepository
        extends JpaRepository<SuspiciousIp, Long> {

    Optional<SuspiciousIp> findByIpAddress(String ipAddress);
}