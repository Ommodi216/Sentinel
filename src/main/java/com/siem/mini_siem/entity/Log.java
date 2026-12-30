package com.siem.mini_siem.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Entity
@Table(name = "logs")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class Log {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String sourceIp;

    private String username;

    private String eventType;

    private String action;

    private String status;

    private String message;

    private String severity;

    private String source;

    private Integer destinationPort;

    private LocalDateTime timestamp;

}