package com.siem.mini_siem.controller;

import com.siem.mini_siem.entity.Log;
import com.siem.mini_siem.service.LogService;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/logs")
public class LogController {

    private final LogService logService;

    public LogController(LogService logService) {
        this.logService = logService;
    }

    @PostMapping
    public Log createLog(@RequestBody Log log) {
        return logService.createLog(log);
    }

    @GetMapping
    public List<Log> getAllLogs() {
        return logService.getAllLogs();
    }

    @GetMapping("/{id}")
    public Log getLogById(@PathVariable Long id) {
        return logService.getLogById(id);
    }

    @DeleteMapping("/{id}")
    public String deleteLog(@PathVariable Long id) {
        logService.deleteLog(id);
        return "Log deleted successfully";
    }
}