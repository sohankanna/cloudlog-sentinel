package com.portfolio.cloudsentinel;

import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

/**
 * A new service dedicated to IP Geolocation.
 * It uses the RestTemplate (which we'll add to the main app) to call a free API.
 */
@Service
public class IpGeolocationService {

    @Autowired
    private RestTemplate restTemplate;

    // We use a free, no-signup-required IP geolocation API
    private static final String API_URL = "http://ip-api.com/json/";

    /**
     * Fetches the location for a given IP address.
     * @param ip The IP address to look up.
     * @return A formatted string like "City, Country" or "Unknown" if it fails.
     */
    public String getLocation(String ip) {
        // Special case: "sso.amazonaws.com" etc. are not real IPs.
        if (ip == null || !ip.matches("^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$")) {
            return "N/A (Service Event)";
        }

        // Avoid looking up local/private IPs
        if (ip.startsWith("192.168.") || ip.startsWith("10.") || ip.equals("127.0.0.1")) {
            return "Private Network";
        }

        try {
            // Call the API: http://ip-api.com/json/203.192.204.94
            String url = API_URL + ip;
            JsonNode response = restTemplate.getForObject(url, JsonNode.class);

            if (response != null && "success".equals(response.path("status").asText())) {
                String city = response.path("city").asText("?");
                String country = response.path("country").asText("?");
                return city + ", " + country;
            } else {
                return "Location Unknown";
            }
        } catch (Exception e) {
            System.err.println("Failed to geolocate IP " + ip + ": " + e.getMessage());
            return "Location API Error";
        }
    }
}

