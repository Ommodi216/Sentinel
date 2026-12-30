package com.siem.mini_siem.specification;

import com.siem.mini_siem.entity.Alert;
import org.springframework.data.jpa.domain.Specification;

public class AlertSpecification {

    public static Specification<Alert> filter(
            String sourceIp,
            String severity,
            String status,
            String alertType
    ) {

        return (root, query, criteriaBuilder) -> {

            var predicate =
                    criteriaBuilder.conjunction();


            if (sourceIp != null &&
                    !sourceIp.isBlank()) {

                predicate.getExpressions().add(
                        criteriaBuilder.like(
                                criteriaBuilder.lower(
                                        root.get("sourceIp")
                                ),
                                "%" +
                                        sourceIp.toLowerCase() +
                                        "%"
                        )
                );
            }


            if (severity != null &&
                    !severity.isBlank()) {

                predicate.getExpressions().add(
                        criteriaBuilder.equal(
                                root.get("severity"),
                                severity
                        )
                );
            }


            if (status != null &&
                    !status.isBlank()) {

                predicate.getExpressions().add(
                        criteriaBuilder.equal(
                                root.get("status"),
                                status
                        )
                );
            }


            if (alertType != null &&
                    !alertType.isBlank()) {

                predicate.getExpressions().add(
                        criteriaBuilder.equal(
                                root.get("alertType"),
                                alertType
                        )
                );
            }


            return predicate;
        };
    }
}