package com.siem.mini_siem.repository;

import com.siem.mini_siem.entity.Log;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;

public interface LogRepository extends JpaRepository<Log, Long> {

    long countBySourceIpAndEventTypeAndStatusAndTimestampAfter(
            String sourceIp,
            String eventType,
            String status,
            LocalDateTime timestamp
    );

    long countBySourceIpAndStatusAndTimestampAfter(
            String sourceIp,
            String status,
            LocalDateTime timestamp
    );

    @Query("""
        SELECT COUNT(DISTINCT l.destinationPort)
        FROM Log l
        WHERE l.sourceIp = :sourceIp
        AND l.destinationPort IS NOT NULL
        AND l.timestamp > :timestamp
    """)
    long countDistinctPorts(
            @Param("sourceIp") String sourceIp,
            @Param("timestamp") LocalDateTime timestamp
    );
}