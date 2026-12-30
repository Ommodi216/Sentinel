package com.siem.mini_siem.service;

import com.siem.mini_siem.dto.DashboardStats;
import com.siem.mini_siem.repository.AlertRepository;
import com.siem.mini_siem.repository.LogRepository;
import org.springframework.stereotype.Service;

@Service
public class DashboardService {

    private final LogRepository logRepository;
    private final AlertRepository alertRepository;

    public DashboardService(
            LogRepository logRepository,
            AlertRepository alertRepository
    ) {
        this.logRepository = logRepository;
        this.alertRepository = alertRepository;
    }

    public DashboardStats getStats() {

        DashboardStats stats = new DashboardStats();

        // Total logs
        stats.setTotalLogs(
                logRepository.count()
        );

        // Total alerts
        stats.setTotalAlerts(
                alertRepository.count()
        );

        // Open alerts
        stats.setOpenAlerts(
                alertRepository.countByStatus("OPEN")
        );

        // Resolved alerts
        stats.setResolvedAlerts(
                alertRepository.countByStatus("RESOLVED")
        );

        // High severity alerts
        stats.setHighSeverityAlerts(
                alertRepository.countBySeverity("HIGH")
        );

        // Brute force alerts
        stats.setBruteForceAlerts(
                alertRepository.countByAlertType("BRUTE_FORCE")
        );

        // Suspicious IP alerts
        stats.setSuspiciousIpAlerts(
                alertRepository.countByAlertType("SUSPICIOUS_IP")
        );

        // Port scan alerts
        stats.setPortScanAlerts(
                alertRepository.countByAlertType("PORT_SCAN")
        );

        return stats;
    }
}