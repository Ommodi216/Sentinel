package com.siem.mini_siem.controller;

import com.siem.mini_siem.ai.AiServiceClient;
import com.siem.mini_siem.entity.Log;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/ai-test")
public class AiTestController {

    private final AiServiceClient aiServiceClient;

    public AiTestController(AiServiceClient aiServiceClient) {
        this.aiServiceClient = aiServiceClient;
    }

    @PostMapping
    public String testAiService(@RequestBody Log log) {
        return aiServiceClient.analyzeLog(log);
    }
}