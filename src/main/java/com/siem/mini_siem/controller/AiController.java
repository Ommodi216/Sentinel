package com.siem.mini_siem.controller;

import com.siem.mini_siem.ai.AiServiceClient;
import com.siem.mini_siem.entity.Log;
import com.siem.mini_siem.service.LogService;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/ai")
public class AiController {

    private final AiServiceClient aiServiceClient;
    private final LogService logService;

    public AiController(
            AiServiceClient aiServiceClient,
            LogService logService
    ) {
        this.aiServiceClient = aiServiceClient;
        this.logService = logService;
    }

    @PostMapping("/analyze")
    public String analyzeLog(
            @RequestBody Log log
    ) {

        return aiServiceClient.analyzeLog(
                log
        );
    }

    @PostMapping("/analyze/{logId}")
    public String analyzeExistingLog(
            @PathVariable Long logId
    ) {

        Log log = logService.getLogById(
                logId
        );

        return aiServiceClient.analyzeLog(
                log
        );
    }
}