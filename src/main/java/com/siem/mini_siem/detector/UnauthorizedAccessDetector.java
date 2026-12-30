package com.siem.mini_siem.detector;

import com.siem.mini_siem.entity.Log;
import com.siem.mini_siem.service.AlertService;
import org.springframework.stereotype.Component;

@Component
public class UnauthorizedAccessDetector {

    private final AlertService alertService;


    public UnauthorizedAccessDetector(
            AlertService alertService
    ) {
        this.alertService = alertService;
    }


    public void detect(Log log) {

        /*
         * Basic validation
         */
        if (log == null || log.getMessage() == null) {
            return;
        }


        String message =
                log.getMessage().toLowerCase();


        /*
         * Detect unauthorized access attempt
         */
        if (
                message.contains("unauthorized") ||
                        message.contains("access denied") ||
                        message.contains("permission denied") ||
                        message.contains("authentication failed")
        ) {


            /*
             * Original / legitimate code
             */
            String originalCode =
                    "public void accessResource(User user) {\n" +
                            "    if (user.isAuthenticated()) {\n" +
                            "        allowAccess(user);\n" +
                            "    }\n" +
                            "}";


            /*
             * Suspicious / modified code
             */
            String suspiciousCode =
                    "public void accessResource(User user) {\n" +
                            "    if (user.isAuthenticated()) {\n" +
                            "        allowAccess(user);\n" +
                            "        executeUnauthorizedCommand();\n" +
                            "    }\n" +
                            "}";


            /*
             * Create alert + code evidence
             */
            alertService.createAlertWithCodeEvidence(

                    "UNAUTHORIZED_ACCESS",

                    log.getSourceIp(),

                    "HIGH",

                    "Unauthorized access attempt detected",

                    originalCode,

                    suspiciousCode,

                    "/application/security/AccessController.java",

                    "JAVA",

                    "UNAUTHORIZED_ACCESS_DETECTOR"
            );
        }
    }
}

