package com.siem.mini_siem.controller;

import com.siem.mini_siem.entity.SuspiciousIp;
import com.siem.mini_siem.service.SuspiciousIpService;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/suspicious-ips")
public class SuspiciousIpController {

    private final SuspiciousIpService suspiciousIpService;

    public SuspiciousIpController(
            SuspiciousIpService suspiciousIpService
    ) {
        this.suspiciousIpService = suspiciousIpService;
    }

    @PostMapping
    public SuspiciousIp addSuspiciousIp(
            @RequestBody SuspiciousIp suspiciousIp
    ) {

        return suspiciousIpService.addSuspiciousIp(
                suspiciousIp.getIpAddress(),
                suspiciousIp.getReason(),
                suspiciousIp.getSeverity()
        );
    }

    @GetMapping
    public List<SuspiciousIp> getAllSuspiciousIps() {

        return suspiciousIpService.getAllSuspiciousIps();
    }
}