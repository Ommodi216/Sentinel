package com.siem.mini_siem.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {

    private final AuthInterceptor authInterceptor =
            new AuthInterceptor();

    @Override
    public void addInterceptors(
            InterceptorRegistry registry) {

        registry
                .addInterceptor(authInterceptor)

                .addPathPatterns(
                        "/dashboard",
                        "/api/dashboard/**",
                        "/api/alerts/**",
                        "/api/users/**",
                        "/api/audit-logs/**"
                )

                .excludePathPatterns(
                        "/api/auth/**"
                );
    }
}