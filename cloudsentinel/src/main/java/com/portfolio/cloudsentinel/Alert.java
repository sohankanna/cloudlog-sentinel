package com.portfolio.cloudsentinel;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * This is the final Alert class.
 * It's a JPA Entity that defines the "ALERT" table in our database.
 * It now includes the 'location' field.
 */
@Entity
public class Alert {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private Long id;

    private String type;

    @Column(length = 1024)
    private String details;

    private String ipAddress;

    // --- NEW FIELD ---
    // This will store the result from our IpGeolocationService (e.g., "Mumbai, India")
    private String location;

    private Instant timestamp;

    // --- CONSTRUCTORS ---

    /**
     * No-argument constructor (REQUIRED BY JPA)
     * JPA needs this to create new instances of the Alert class when it retrieves them from the database.
     */
    public Alert() {
    }

    /**
     * This is the constructor we now use in our LogAnalyzerService.
     * It includes the new 'location' field.
     */
    public Alert(String type, String details, String ipAddress, String location, Instant timestamp) {
        this.type = type;
        this.details = details;
        this.ipAddress = ipAddress;
        this.location = location; // Set the new field
        this.timestamp = timestamp;
    }

    // --- GETTERS AND SETTERS (REQUIRED BY JPA & JACKSON) ---
    // (All the old ones are the same)

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getType() {
        return type;
    }

    public void setType(String type) {
        this.type = type;
    }

    public String getDetails() {
        return details;
    }

    public void setDetails(String details) {
        this.details = details;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(Instant timestamp) {
        this.timestamp = timestamp;
    }

    // --- GETTER/SETTER FOR NEW FIELD ---
    public String getLocation() {
        return location;
    }

    public void setLocation(String location) {
        this.location = location;
    }
}