package com.siem.mini_siem.service;

import com.siem.mini_siem.detector.BruteForceDetector;
import com.siem.mini_siem.entity.Log;
import com.siem.mini_siem.repository.LogRepository;
import org.springframework.stereotype.Service;
import com.siem.mini_siem.detector.SuspiciousIpDetector;
import com.siem.mini_siem.detector.PortScanDetector;

import java.time.LocalDateTime;
import java.util.List;

import com.siem.mini_siem.detector.UnauthorizedAccessDetector;

@Service
public class LogService {

    private final LogRepository logRepository;
    private final BruteForceDetector bruteForceDetector;
    private final SuspiciousIpDetector suspiciousIpDetector;
    private final PortScanDetector portScanDetector;
    private final UnauthorizedAccessDetector unauthorizedAccessDetector;


    public LogService(
            LogRepository logRepository,
            BruteForceDetector bruteForceDetector,
            SuspiciousIpDetector suspiciousIpDetector,
            PortScanDetector portScanDetector,
            UnauthorizedAccessDetector unauthorizedAccessDetector
    ) {
        this.logRepository = logRepository;
        this.bruteForceDetector = bruteForceDetector;
        this.suspiciousIpDetector = suspiciousIpDetector;
        this.portScanDetector = portScanDetector;
        this.unauthorizedAccessDetector = unauthorizedAccessDetector;
    }

    public Log createLog(Log log) {

        log.setTimestamp(LocalDateTime.now());

        Log savedLog = logRepository.save(log);

        unauthorizedAccessDetector.detect(savedLog);

        bruteForceDetector.analyze(savedLog);

        suspiciousIpDetector.analyze(savedLog);

        portScanDetector.analyze(savedLog);
        return savedLog;
    }

    public List<Log> getAllLogs() {
        return logRepository.findAll();
    }

    public Log getLogById(Long id) {
        return logRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Log not found"));
    }

    public void deleteLog(Long id) {
        logRepository.deleteById(id);
    }
}