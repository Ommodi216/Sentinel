package com.siem.mini_siem.ai;

import com.siem.mini_siem.entity.Log;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.ZoneId;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

@Service
public class AiServiceClient {

    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    public AiServiceClient(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;

        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    public String analyzeLog(Log log) {

        Map<String, Object> request = new HashMap<>();

        // ----------------------------------------
        // Timestamp
        // ----------------------------------------

        request.put(
                "timestamp",
                log.getTimestamp() != null
                        ? log.getTimestamp()
                        .atZone(ZoneId.systemDefault())
                        .toInstant()
                        .toEpochMilli() / 1000.0
                        : 0.0
        );

        // ----------------------------------------
        // Basic network information
        // ----------------------------------------

        request.put("source_ip", log.getSourceIp());
        request.put("destination_ip", null);

        request.put("source_port", null);
        request.put(
                "destination_port",
                log.getDestinationPort()
        );

        request.put(
                "protocol",
                detectProtocol(log)
        );

        // ----------------------------------------
        // Derived security features
        // ----------------------------------------

        request.put(
                "failed_attempts",
                calculateFailedAttempts(log)
        );

        request.put(
                "successful_attempts",
                calculateSuccessfulAttempts(log)
        );

        request.put(
                "request_count",
                calculateRequestCount(log)
        );

        request.put(
                "response_size",
                calculateResponseSize(log)
        );

        request.put(
                "suspicious",
                isSuspicious(log) ? 1 : 0
        );

        request.put(
                "unauthorized",
                isUnauthorized(log) ? 1 : 0
        );

        request.put(
                "risk_score",
                calculateRiskScore(log)
        );

        // ----------------------------------------
        // Identity / system information
        // ----------------------------------------

        request.put(
                "user",
                log.getUsername()
        );

        request.put("host", null);
        request.put("process", null);

        try {

            String jsonBody =
                    objectMapper.writeValueAsString(request);

            System.out.println();
            System.out.println("========================================");
            System.out.println("SENTINEL AI REQUEST");
            System.out.println("========================================");
            System.out.println(jsonBody);
            System.out.println("========================================");
            System.out.println();

            HttpRequest httpRequest =
                    HttpRequest.newBuilder()
                            .uri(
                                    URI.create(
                                            "http://localhost:8000/analyze"
                                    )
                            )
                            .header(
                                    "Content-Type",
                                    "application/json"
                            )
                            .header(
                                    "Accept",
                                    "application/json"
                            )
                            .POST(
                                    HttpRequest.BodyPublishers.ofString(
                                            jsonBody
                                    )
                            )
                            .build();

            HttpResponse<String> response =
                    httpClient.send(
                            httpRequest,
                            HttpResponse.BodyHandlers.ofString()
                    );

            System.out.println();
            System.out.println("========================================");
            System.out.println("SENTINEL AI RESPONSE");
            System.out.println(
                    "HTTP STATUS: "
                            + response.statusCode()
            );
            System.out.println(response.body());
            System.out.println("========================================");
            System.out.println();

            if (response.statusCode() < 200
                    || response.statusCode() >= 300) {

                throw new RuntimeException(
                        "AI Service returned HTTP "
                                + response.statusCode()
                                + ": "
                                + response.body()
                );
            }

            return response.body();

        } catch (Exception e) {

            System.out.println();
            System.out.println("========================================");
            System.out.println("AI CLIENT ERROR");
            System.out.println(
                    "TYPE: "
                            + e.getClass().getName()
            );
            System.out.println(
                    "MESSAGE: "
                            + e.getMessage()
            );
            System.out.println("========================================");
            System.out.println();

            throw new RuntimeException(
                    "Failed to call AI service: "
                            + e.getMessage(),
                    e
            );
        }
    }

    // ==================================================
    // FEATURE ENGINEERING
    // ==================================================

    private int calculateFailedAttempts(Log log) {

        String eventType = normalize(
                log.getEventType()
        );

        String status = normalize(
                log.getStatus()
        );

        String action = normalize(
                log.getAction()
        );

        if (eventType.contains("BRUTE_FORCE")) {
            return 10;
        }

        if (status.contains("FAILED")
                && action.contains("LOGIN")) {
            return 5;
        }

        if (status.contains("FAILED")) {
            return 3;
        }

        return 0;
    }

    private int calculateSuccessfulAttempts(Log log) {

        String status = normalize(
                log.getStatus()
        );

        if (status.contains("SUCCESS")) {
            return 1;
        }

        if (status.contains("SUCCEEDED")) {
            return 1;
        }

        return 0;
    }

    private int calculateRequestCount(Log log) {

        String eventType = normalize(
                log.getEventType()
        );

        if (eventType.contains("BRUTE_FORCE")) {
            return 10;
        }

        if (eventType.contains("PORT_SCAN")) {
            return 20;
        }

        if (eventType.contains("SUSPICIOUS")) {
            return 5;
        }

        return 1;
    }

    private int calculateResponseSize(Log log) {

        String message = log.getMessage();

        if (message == null) {
            return 0;
        }

        return Math.min(
                message.length() * 10,
                5000
        );
    }

    private boolean isSuspicious(Log log) {

        String eventType = normalize(
                log.getEventType()
        );

        String severity = normalize(
                log.getSeverity()
        );

        return eventType.contains("SUSPICIOUS")
                || eventType.contains("PORT_SCAN")
                || eventType.contains("BRUTE_FORCE")
                || severity.equals("HIGH")
                || severity.equals("CRITICAL");
    }

    private boolean isUnauthorized(Log log) {

        String eventType = normalize(
                log.getEventType()
        );

        return eventType.contains("UNAUTHORIZED");
    }

    private double calculateRiskScore(Log log) {

        if (log.getSeverity() == null) {
            return 0.0;
        }

        return switch (
                log.getSeverity().toUpperCase(Locale.ROOT)
                ) {
            case "CRITICAL" -> 100.0;
            case "HIGH" -> 85.0;
            case "MEDIUM" -> 60.0;
            case "LOW" -> 30.0;
            default -> 0.0;
        };
    }

    private String detectProtocol(Log log) {

        String source = normalize(
                log.getSource()
        );

        if (source.contains("SSH")
                || source.contains("HTTP")
                || source.contains("HTTPS")
                || source.contains("TCP")) {

            return "TCP";
        }

        if (source.contains("UDP")) {
            return "UDP";
        }

        if (source.contains("ICMP")) {
            return "ICMP";
        }

        return null;
    }

    private String normalize(String value) {

        if (value == null) {
            return "";
        }

        return value
                .trim()
                .toUpperCase(Locale.ROOT);
    }
}