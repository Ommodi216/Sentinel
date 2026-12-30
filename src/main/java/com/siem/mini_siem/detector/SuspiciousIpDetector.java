package com.siem.mini_siem.detector;

import com.siem.mini_siem.entity.Log;
import com.siem.mini_siem.service.AlertService;
import com.siem.mini_siem.service.SuspiciousIpService;
import org.springframework.stereotype.Component;

@Component
public class SuspiciousIpDetector {

    private final SuspiciousIpService suspiciousIpService;
    private final AlertService alertService;

    public SuspiciousIpDetector(
            SuspiciousIpService suspiciousIpService,
            AlertService alertService
    ) {
        this.suspiciousIpService = suspiciousIpService;
        this.alertService = alertService;
    }

    public void analyze(Log log) {

        String ip = log.getSourceIp();

        if (ip == null || ip.isBlank()) {
            return;
        }

        boolean suspicious =
                suspiciousIpService.isSuspicious(ip);

        if (!suspicious) {
            return;
        }

        System.out.println(
                "🚨 SUSPICIOUS IP DETECTED: " + ip
        );

        alertService.createAlert(
                "SUSPICIOUS_IP",
                ip,
                "HIGH",
                "Activity detected from a known suspicious IP"
        );
    }
}