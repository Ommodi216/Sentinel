package com.siem.mini_siem.detector;

import com.siem.mini_siem.entity.Log;
import com.siem.mini_siem.repository.LogRepository;
import com.siem.mini_siem.service.AlertService;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;

@Component
public class PortScanDetector {

    private final LogRepository logRepository;
    private final AlertService alertService;

    private static final int MAX_PORTS = 5;
    private static final int TIME_WINDOW_MINUTES = 5;

    public PortScanDetector(
            LogRepository logRepository,
            AlertService alertService
    ) {
        this.logRepository = logRepository;
        this.alertService = alertService;
    }

    public void analyze(Log log) {

        String ip = log.getSourceIp();

        Integer port = log.getDestinationPort();

        // IP or port missing
        if (ip == null || ip.isBlank() || port == null) {
            return;
        }

        LocalDateTime windowStart =
                LocalDateTime.now()
                        .minusMinutes(TIME_WINDOW_MINUTES);

        long uniquePorts =
                logRepository.countDistinctPorts(
                        ip,
                        windowStart
                );

        System.out.println(
                "IP: " + ip +
                        " | Unique ports in last " +
                        TIME_WINDOW_MINUTES +
                        " minutes: " +
                        uniquePorts
        );

        if (uniquePorts >= MAX_PORTS) {

            System.out.println(
                    "PORT SCAN DETECTED: " + ip
            );

            alertService.createAlert(
                    "PORT_SCAN",
                    ip,
                    "MEDIUM",
                    uniquePorts +
                            " different ports accessed from the same IP within " +
                            TIME_WINDOW_MINUTES +
                            " minutes"
            );
        }
    }
}