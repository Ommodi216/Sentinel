package com.siem.mini_siem.detector;

import com.siem.mini_siem.entity.Log;
import com.siem.mini_siem.repository.LogRepository;
import com.siem.mini_siem.service.AlertService;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;

@Component
public class BruteForceDetector {

    private final LogRepository logRepository;
    private final AlertService alertService;

    private static final int MAX_ATTEMPTS = 5;
    private static final int TIME_WINDOW_MINUTES = 5;

    public BruteForceDetector(
            LogRepository logRepository,
            AlertService alertService
    ) {
        this.logRepository = logRepository;
        this.alertService = alertService;
    }

    public void analyze(Log log) {

        // Only analyze LOGIN events
        if (!"LOGIN".equalsIgnoreCase(log.getEventType())) {
            return;
        }

        // Only analyze FAILED login attempts
        if (!"FAILED".equalsIgnoreCase(log.getStatus())) {
            return;
        }

        String ip = log.getSourceIp();

        // Last 5 minutes
        LocalDateTime windowStart =
                LocalDateTime.now()
                        .minusMinutes(TIME_WINDOW_MINUTES);

        // Count failed login attempts from same IP
        long failedAttempts =
                logRepository
                        .countBySourceIpAndEventTypeAndStatusAndTimestampAfter(
                                ip,
                                "LOGIN",
                                "FAILED",
                                windowStart
                        );

        System.out.println(
                "IP: " + ip +
                        " | Failed attempts in last " +
                        TIME_WINDOW_MINUTES +
                        " minutes: " +
                        failedAttempts
        );

        // Brute force detection
        if (failedAttempts >= MAX_ATTEMPTS) {

            System.out.println(
                    "BRUTE FORCE ATTACK DETECTED: " + ip
            );

            alertService.createAlert(
                    "BRUTE_FORCE",
                    ip,
                    "HIGH",
                    failedAttempts +
                            " failed login attempts detected from the same IP within " +
                            TIME_WINDOW_MINUTES +
                            " minutes"
            );
        }
    }
}