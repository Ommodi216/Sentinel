package com.siem.mini_siem.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.web.servlet.HandlerInterceptor;

public class AuthInterceptor implements HandlerInterceptor {

    @Override
    public boolean preHandle(
            HttpServletRequest request,
            HttpServletResponse response,
            Object handler) throws Exception {

        HttpSession session =
                request.getSession(false);

        boolean loggedIn =
                session != null &&
                        session.getAttribute("userId") != null;


        /*
         * =====================================================
         * AUTHENTICATION CHECK
         * =====================================================
         */

        if (!loggedIn) {

            if (request.getRequestURI()
                    .startsWith("/api/")) {

                response.setStatus(
                        HttpServletResponse.SC_UNAUTHORIZED
                );

                response.setContentType(
                        "application/json"
                );

                response.getWriter().write(
                        "{\"message\":\"Authentication required\"}"
                );

                return false;
            }

            response.sendRedirect("/login");

            return false;
        }


        /*
         * =====================================================
         * GET CURRENT USER ROLE
         * =====================================================
         */

        String role =
                (String) session.getAttribute("role");


        /*
         * =====================================================
         * ADMIN ONLY
         *
         * /api/users/**
         * =====================================================
         */

        if (request.getRequestURI()
                .startsWith("/api/users")) {

            if (!"ADMIN".equalsIgnoreCase(role)) {

                response.setStatus(
                        HttpServletResponse.SC_FORBIDDEN
                );

                response.setContentType(
                        "application/json"
                );

                response.getWriter().write(
                        "{\"message\":\"Admin access required\"}"
                );

                return false;
            }
        }


        /*
         * =====================================================
         * RESOLVE ALERT
         *
         * ADMIN + ANALYST allowed
         * VIEWER forbidden
         * =====================================================
         */

        if (request.getRequestURI().matches(
                "/api/alerts/[0-9]+/status")) {

            if ("VIEWER".equalsIgnoreCase(role)) {

                response.setStatus(
                        HttpServletResponse.SC_FORBIDDEN
                );

                response.setContentType(
                        "application/json"
                );

                response.getWriter().write(
                        "{\"message\":\"You do not have permission to resolve alerts\"}"
                );

                return false;
            }
        }


        return true;
    }
}