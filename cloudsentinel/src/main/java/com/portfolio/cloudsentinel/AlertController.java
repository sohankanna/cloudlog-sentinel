package com.portfolio.cloudsentinel;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * This REST Controller is the "API" for our frontend.
 * It now talks directly to the AlertRepository to get and delete data.
 * This is a much better design (separation of concerns).
 */
@RestController
@RequestMapping("/api") // All methods in this class will be under /api
public class AlertController {

    /**
     * NEW: Autowire the AlertRepository.
     * This is the same repository the LogAnalyzerService uses to SAVE alerts.
     * We will use it to GET and DELETE alerts.
     */
    @Autowired
    private AlertRepository alertRepository;

    /**
     * Handles GET /api/alerts
     * Fetches all alerts from the database, sorted by the newest first.
     * This is the endpoint our frontend dashboard calls every 5 seconds.
     */
    @GetMapping("/alerts")
    public List<Alert> getAlerts() {
        // We use our custom "finder" method to get alerts sorted by time
        return alertRepository.findAllByOrderByTimestampDesc();
    }

    /**
     * Handles DELETE /api/alerts
     * Deletes ALL alerts from the database.
     * This is the endpoint our "Clear Alerts" button calls.
     */
    @DeleteMapping("/alerts")
    public ResponseEntity<Void> clearAlerts() {
        alertRepository.deleteAll();
        System.out.println("!!! All alerts cleared from the database !!!");
        // Return a 200 OK response with no body
        return ResponseEntity.ok().build();
    }
}