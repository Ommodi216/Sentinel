package com.siem.mini_siem.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class PageController {

    // Application start -> Login page
    @GetMapping("/")
    public String home() {
        return "home";
    }

    // Login page
    @GetMapping("/login")
    public String loginPage() {
        return "login";
    }

    // Signup page
    @GetMapping("/signup")
    public String signupPage() {
        return "signup";
    }

    // Dashboard
    @GetMapping("/dashboard")
    public String dashboardPage() {
        return "dashboard";
    }
}

