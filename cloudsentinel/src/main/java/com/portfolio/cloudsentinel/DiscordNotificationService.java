package com.portfolio.cloudsentinel;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * A service dedicated to sending formatted notifications to a Discord webhook.
 */
@Service
public class DiscordNotificationService {

    @Autowired
    private RestTemplate restTemplate;

    @Value("${discord.webhook.url}")
    private String webhookUrl;

    /**
     * Sends a formatted "Embed" message to Discord.
     * @param alert The Alert object containing all data.
     */
    public void sendNotification(Alert alert) {
        if (webhookUrl == null || webhookUrl.isEmpty() || webhookUrl.equals("<PASTE-YOUR-NEW-WEBHOOK-URL-HERE>")) {
            System.err.println("Discord webhook URL is not set or is still the default. Skipping notification.");
            return;
        }

        // 1. Create the top-level message object
        DiscordMessage message = new DiscordMessage();
        message.setUsername("CloudLog Sentinel"); // The bot's name

        // 2. Create the "Embed" (the fancy formatted card)
        Embed embed = new Embed();
        embed.setTitle(alert.getType());
        embed.setDescription(alert.getDetails());
        embed.setTimestamp(alert.getTimestamp().toString());
        embed.setColor(getEmbedColor(alert.getType())); // Set color based on severity

        // 3. Add the data fields (IP, Location, Time)
        embed.setFields(List.of(
                new Field("IP Address", alert.getIpAddress(), true),
                new Field("Location", alert.getLocation(), true),
                new Field("Time (UTC)",
                        alert.getTimestamp().atZone(java.time.ZoneOffset.UTC).format(DateTimeFormatter.ofPattern("HH:mm:ss")),
                        true)
        ));

        // 4. Add the embed to the message
        message.setEmbeds(List.of(embed));

        // 5. Send the POST request to Discord
        try {
            restTemplate.postForObject(webhookUrl, message, String.class);
        } catch (Exception e) {
            System.err.println("Error sending Discord notification: " + e.getMessage());
        }
    }

    /**
     * Helper method to pick a color for the embed's side-bar.
     * Discord uses decimal representations of hex colors.
     * NEW: Added 4 new alert types.
     */
    private int getEmbedColor(String alertType) {
        switch (alertType) {
            // --- CRITICAL ALERTS ---
            case "CRITICAL: Public Firewall Change":
            case "CRITICAL: CloudTrail Tampering":
            case "CRITICAL: S3 Policy/ACL Changed":
            case "CRITICAL: IAM Admin Escalation":
                return 11271280; // Purple

            // --- HIGH ALERTS ---
            case "HIGH: IAM User Created":
            case "HIGH: Access Key Created":
            case "HIGH: IAM Login Profile Created":
            case "HIGH: Secrets Manager Access":
                return 15158332; // Red

            // --- MEDIUM ALERTS ---
            case "MEDIUM: Root User Activity":
                return 15105570; // Orange

            // --- LOW ALERTS ---
            case "LOW: Failed Console Login":
                return 15844367; // Yellow/Amber

            // --- DEFAULT ---
            default:
                return 3447003; // Default Gray
        }
    }

    // --- Helper classes to build the JSON structure Discord expects ---
    // (These are unchanged)

    private static class DiscordMessage {
        private String username;
        private List<Embed> embeds;

        public String getUsername() { return username; }
        public void setUsername(String username) { this.username = username; }
        public List<Embed> getEmbeds() { return embeds; }
        public void setEmbeds(List<Embed> embeds) { this.embeds = embeds; }
    }

    private static class Embed {
        private String title;
        private String description;
        private int color;
        private List<Field> fields;
        private String timestamp;

        public String getTitle() { return title; }
        public void setTitle(String title) { this.title = title; }
        public String getDescription() { return description; }
        public void setDescription(String description) { this.description = description; }
        public int getColor() { return color; }
        public void setColor(int color) { this.color = color; }
        public List<Field> getFields() { return fields; }
        public void setFields(List<Field> fields) { this.fields = fields; }
        public String getTimestamp() { return timestamp; }
        public void setTimestamp(String timestamp) { this.timestamp = timestamp; }
    }

    private static class Field {
        private String name;
        private String value;
        private boolean inline;

        public Field(String name, String value, boolean inline) {
            this.name = name;
            this.value = value;
            this.inline = inline;
        }

        public String getName() { return name; }
        public void setName(String name) { this.name = name; }
        public String getValue() { return value; }
        public void setValue(String value) { this.value = value; }
        public boolean isInline() { return inline; }
        public void setInline(boolean inline) { this.inline = inline; }
    }
}