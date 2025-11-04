package com.portfolio.cloudsentinel;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

/**
 * This is an interface, not a class!
 * By extending JpaRepository, Spring Data JPA automatically creates a fully-functional
 * "bean" that can save, delete, find, and update Alerts in our H2 database.
 *
 * We don't have to write any SQL!
 */
public interface AlertRepository extends JpaRepository<Alert, Long> {

    /**
     * This is a custom query method.
     * Spring Data JPA is smart enough to understand this method name and
     * will automatically create a query:
     * "find all alerts, order them by the 'timestamp' field in descending order"
     * This ensures our newest alerts always appear at the top.
     */
    List<Alert> findAllByOrderByTimestampDesc();
}