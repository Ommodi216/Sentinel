package com.siem.mini_siem.service;

import com.siem.mini_siem.entity.SuspiciousIp;
import com.siem.mini_siem.repository.SuspiciousIpRepository;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

@Service
public class SuspiciousIpService {

    private final SuspiciousIpRepository suspiciousIpRepository;

    public SuspiciousIpService(
            SuspiciousIpRepository suspiciousIpRepository
    ) {
        this.suspiciousIpRepository = suspiciousIpRepository;
    }

    public SuspiciousIp addSuspiciousIp(
            String ipAddress,
            String reason,
            String severity
    ) {

        if (suspiciousIpRepository
                .findByIpAddress(ipAddress)
                .isPresent()) {

            throw new RuntimeException(
                    "IP already exists in suspicious IP list"
            );
        }

        SuspiciousIp suspiciousIp = new SuspiciousIp();

        suspiciousIp.setIpAddress(ipAddress);
        suspiciousIp.setReason(reason);
        suspiciousIp.setSeverity(severity);
        suspiciousIp.setCreatedAt(LocalDateTime.now());

        return suspiciousIpRepository.save(suspiciousIp);
    }

    public boolean isSuspicious(String ipAddress) {

        return suspiciousIpRepository
                .findByIpAddress(ipAddress)
                .isPresent();
    }

    public List<SuspiciousIp> getAllSuspiciousIps() {

        return suspiciousIpRepository.findAll();
    }
}