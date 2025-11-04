package com.portfolio.cloudsentinel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;

import jakarta.annotation.PostConstruct;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.zip.GZIPInputStream;

@Service
@EnableScheduling
public class LogAnalyzerService {

    // --- AWS Config ---
    @Value("${aws.accessKeyId}")
    private String accessKey;
    @Value("${aws.secretAccessKey}")
    private String secretKey;
    @Value("${aws.region}")
    private String region;
    @Value("${app.bucketName}")
    private String bucketName;

    // --- Spring Components ---
    private S3Client s3Client;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    private AlertRepository alertRepository;
    @Autowired
    private IpGeolocationService ipGeolocationService;
    @Autowired
    private DiscordNotificationService discordNotificationService;

    private final Set<String> processedFiles = new HashSet<>();

    /**
     * "Safelist" of read-only root events to IGNORE.
     * This dramatically reduces noise.
     */
    private static final Set<String> SAFE_ROOT_EVENTS = Set.of(
            // General Read/List
            "ListEvents", "ListTrails", "DescribeTrails", "GetTrailStatus", "LookupEvents",
            "ListEventDataStores", "GetEventDataStore", "GetInsightSelectors", "DescribeAccountAttributes",
            "DescribeSecurityGroups", "DescribeSecurityGroupRules", "DescribeVpcs", "ListInstances",
            "DescribeInstanceStatus", "DescribeVolumes", "DescribeAvailabilityZones",
            "DescribeAddresses", "DescribeLaunchTemplates", "DescribeKeyPairs", "DescribeSnapshots",
            "ListPolicies", "GetPolicy", "GetAccountPasswordPolicy", "GetAccountSummary",
            "ListUsers", "ListGroups", "ListRoles", "Search", "ListIndexes", "ListManagedNotificationEvents",
            "GetFeatureOptInStatus", "GetAccountColor", "GetAccountPlanState", "GetCostAndUsage",
            "GetCostForecast", "DescribeEventAggregates", "ListEnrollmentStatuses", "DescribeOrganization",
            "DescribeRegisteredRegions", "ListMFADevices", "ListGroupsForUser", "GetUser", "GetLoginProfile",
            "ListAccessKeys", "ListUserPolicies", "ListUserTags", "ListServiceSpecificCredentials",
            "ListSigningCertificates", "ListSSHPublicKeys", "ListPolicyGenerations", "ListAttachedUserPolicies",
            // S3 read-only
            "GetBucketPolicy", "GetBucketAcl", "ListBuckets", "GetBucketLocation"
    );


    @PostConstruct
    private void init() {
        AwsBasicCredentials credentials = AwsBasicCredentials.create(accessKey, secretKey);
        this.s3Client = S3Client.builder()
                .region(Region.of(region))
                .credentialsProvider(StaticCredentialsProvider.create(credentials))
                .build();
        System.out.println("S3 Client Initialized. Ready to analyze logs.");
    }

    /**
     * Efficiently scans S3 for *today's* logs.
     */
    @Scheduled(fixedDelay = 60000)
    public void analyzeLogs() {
        System.out.println("-------------------------------------");
        System.out.println("Checking for new logs...");

        try {
            LocalDate today = LocalDate.now(ZoneOffset.UTC);
            String year = today.format(DateTimeFormatter.ofPattern("yyyy"));
            String month = today.format(DateTimeFormatter.ofPattern("MM"));
            String day = today.format(DateTimeFormatter.ofPattern("dd"));

            Set<String> regionsToScan = new HashSet<>();
            regionsToScan.add(region); // Your home region
            regionsToScan.add("us-east-1"); // Global services region

            String accountId = getAccountIdFromBucketName(bucketName);
            if (accountId == null) {
                System.err.println("Could not determine Account ID from bucket name. Aborting scan.");
                return;
            }

            for (String scanRegion : regionsToScan) {
                String prefix = String.format("AWSLogs/%s/CloudTrail/%s/%s/%s/%s/",
                        accountId, scanRegion, year, month, day);

                ListObjectsV2Request listRequest = ListObjectsV2Request.builder()
                        .bucket(bucketName)
                        .prefix(prefix)
                        .build();

                for (S3Object s3Object : s3Client.listObjectsV2(listRequest).contents()) {
                    String fileKey = s3Object.key();
                    if (fileKey.endsWith(".json.gz") && !processedFiles.contains(fileKey)) {
                        System.out.println("Found new log file, processing: " + fileKey);
                        processLogFile(fileKey);
                        processedFiles.add(fileKey);
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("Error during log analysis scan: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private String getAccountIdFromBucketName(String bucketName) {
        try {
            String[] parts = bucketName.split("-");
            for (String part : parts) {
                if (part.length() == 12 && part.matches("\\d+")) {
                    return part;
                }
            }
        } catch (Exception e) {
            System.err.println("Error parsing Account ID from bucket name: " + e.getMessage());
        }
        return null;
    }

    private void processLogFile(String fileKey) {
        try (GZIPInputStream gzipStream = new GZIPInputStream(s3Client.getObject(GetObjectRequest.builder().bucket(bucketName).key(fileKey).build()));
             BufferedReader reader = new BufferedReader(new InputStreamReader(gzipStream))) {

            JsonNode root = objectMapper.readTree(reader);
            JsonNode records = root.path("Records");

            if (records.isArray()) {
                for (JsonNode record : records) {
                    // --- Run all 10 detection rules for each event ---
                    detectRootUserActivity(record);
                    detectFailedConsoleLogins(record);
                    detectSecurityGroupChanges(record);
                    detectUserCreation(record);
                    detectAccessKeyCreation(record);
                    detectTrailTampering(record);

                    // --- NEW 4 RULES ADDED ---
                    detectS3PolicyChange(record);
                    detectPrivilegeEscalation(record);
                    detectLoginProfileCreation(record);
                    detectSecretAccess(record);
                }
            }
        } catch (Exception e) {
            System.err.println("Error processing file " + fileKey + ": " + e.getMessage());
        }
    }

    // Helper method to create, save, and send an alert
    private void createAndSendAlert(String type, String details, String ipAddress, String location, Instant timestamp) {
        try {
            Alert newAlert = new Alert(type, details, ipAddress, location, timestamp);
            alertRepository.save(newAlert);
            discordNotificationService.sendNotification(newAlert);
            System.out.println("!!! " + type + " DETECTED [Location: " + location + "] and SAVED to database !!!");
        } catch (Exception e) {
            System.err.println("Error creating/sending alert: " + e.getMessage());
        }
    }

    // --- Standard helper to get common fields ---
    private AlertBaseData extractBaseData(JsonNode record) {
        String sourceIP = record.at("/sourceIPAddress").asText();
        String eventTime = record.at("/eventTime").asText();
        String location = ipGeolocationService.getLocation(sourceIP);
        String actingUser = record.at("/userIdentity/userName").asText("UnknownUser");
        // Handle cases where user is root or federated
        if ("Root".equals(record.at("/userIdentity/type").asText())) {
            actingUser = "Root";
        } else if (actingUser.equals("UnknownUser") && record.has("userIdentity")) {
            actingUser = record.at("/userIdentity/arn").asText("UnknownUser");
        }
        return new AlertBaseData(sourceIP, location, Instant.parse(eventTime), actingUser);
    }
    // Helper record to pass base data
    private record AlertBaseData(String ip, String location, Instant time, String user) {}


    // --- DETECTION RULE 1 (Updated with Noise Reduction) ---
    private void detectRootUserActivity(JsonNode record) {
        try {
            String eventName = record.at("/eventName").asText();
            // RULE: Is user Root? AND is the event NOT in our safe list?
            if ("Root".equals(record.at("/userIdentity/type").asText()) && !SAFE_ROOT_EVENTS.contains(eventName)) {

                String eventSource = record.at("/eventSource").asText();
                AlertBaseData baseData = extractBaseData(record);

                createAndSendAlert(
                        "MEDIUM: Root User Activity", // Re-classified as Medium
                        "Event: " + eventName + " (" + eventSource + ")",
                        baseData.ip(),
                        baseData.location(),
                        baseData.time()
                );
            }
        } catch (Exception e) { /* Silently ignore */ }
    }

    // --- DETECTION RULE 2 (Classified as Low) ---
    private void detectFailedConsoleLogins(JsonNode record) {
        try {
            if ("ConsoleLogin".equals(record.at("/eventName").asText()) && record.has("errorMessage")) {
                if (record.at("/errorMessage").asText().contains("Failed authentication")) {
                    String user = record.at("/userIdentity/userName").asText("UnknownUser");
                    AlertBaseData baseData = extractBaseData(record);

                    createAndSendAlert(
                            "LOW: Failed Console Login", // Classified as Low
                            "User: " + user + " (" + record.at("/errorMessage").asText() + ")",
                            baseData.ip(),
                            baseData.location(),
                            baseData.time()
                    );
                }
            }
        } catch (Exception e) { /* Silently ignore */ }
    }

    // --- DETECTION RULE 3 (Critical) ---
    private void detectSecurityGroupChanges(JsonNode record) {
        try {
            if ("AuthorizeSecurityGroupIngress".equals(record.at("/eventName").asText())) {
                JsonNode items = record.at("/requestParameters/ipPermissions/items");
                if (items.isArray()) {
                    for (JsonNode item : items) {
                        JsonNode ipRanges = item.at("/ipRanges/items");
                        if (ipRanges.isArray()) {
                            for (JsonNode ipRange : ipRanges) {
                                if ("0.0.0.0/0".equals(ipRange.at("/cidrIp").asText())) {
                                    int fromPort = item.at("/fromPort").asInt(0);
                                    int toPort = item.at("/toPort").asInt(0);
                                    String portRange = (fromPort == toPort) ? String.valueOf(fromPort) : fromPort + "-" + toPort;
                                    AlertBaseData baseData = extractBaseData(record);

                                    createAndSendAlert(
                                            "CRITICAL: Public Firewall Change",
                                            "Port " + portRange + " opened to 0.0.0.0/0 by " + baseData.user(),
                                            baseData.ip(),
                                            baseData.location(),
                                            baseData.time()
                                    );
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception e) { /* Silently ignore */ }
    }

    // --- DETECTION RULE 4 (High) ---
    private void detectUserCreation(JsonNode record) {
        try {
            if ("CreateUser".equals(record.at("/eventName").asText())) {
                String newUserName = record.at("/requestParameters/userName").asText("Unknown");
                AlertBaseData baseData = extractBaseData(record);

                createAndSendAlert(
                        "HIGH: IAM User Created",
                        "New user '" + newUserName + "' created by '" + baseData.user() + "'",
                        baseData.ip(),
                        baseData.location(),
                        baseData.time()
                );
            }
        } catch (Exception e) { /* Silently ignore */ }
    }

    // --- DETECTION RULE 5 (High) ---
    private void detectAccessKeyCreation(JsonNode record) {
        try {
            if ("CreateAccessKey".equals(record.at("/eventName").asText())) {
                String forUserName = record.at("/requestParameters/userName").asText("Unknown");
                AlertBaseData baseData = extractBaseData(record);

                createAndSendAlert(
                        "HIGH: Access Key Created",
                        "New access key for user '" + forUserName + "' created by '" + baseData.user() + "'",
                        baseData.ip(),
                        baseData.location(),
                        baseData.time()
                );
            }
        } catch (Exception e) { /* Silently ignore */ }
    }

    // --- DETECTION RULE 6 (Critical) ---
    private void detectTrailTampering(JsonNode record) {
        try {
            String eventName = record.at("/eventName").asText();
            if ("StopLogging".equals(eventName) || "DeleteTrail".equals(eventName)) {
                String trailName = record.at("/requestParameters/name").asText("Unknown");
                AlertBaseData baseData = extractBaseData(record);

                createAndSendAlert(
                        "CRITICAL: CloudTrail Tampering",
                        "User '" + baseData.user() + "' performed '" + eventName + "' on trail '" + trailName + "'",
                        baseData.ip(),
                        baseData.location(),
                        baseData.time()
                );
            }
        } catch (Exception e) { /* Silently ignore */ }
    }

    // --- NEW DETECTION RULE 7 ---
    private void detectS3PolicyChange(JsonNode record) {
        try {
            String eventName = record.at("/eventName").asText();
            if ("PutBucketPolicy".equals(eventName) || "PutBucketAcl".equals(eventName) || "DeleteBucketPolicy".equals(eventName)) {
                String bucketName = record.at("/requestParameters/bucketName").asText("Unknown");
                AlertBaseData baseData = extractBaseData(record);

                createAndSendAlert(
                        "CRITICAL: S3 Policy/ACL Changed",
                        "Bucket policy/ACL for '" + bucketName + "' modified by '" + baseData.user() + "'. Review immediately.",
                        baseData.ip(),
                        baseData.location(),
                        baseData.time()
                );
            }
        } catch (Exception e) { /* Silently ignore */ }
    }

    // --- NEW DETECTION RULE 8 ---
    private void detectPrivilegeEscalation(JsonNode record) {
        try {
            String eventName = record.at("/eventName").asText();
            if ("AttachUserPolicy".equals(eventName) || "AttachGroupPolicy".equals(eventName) || "AttachRolePolicy".equals(eventName)) {
                String policyArn = record.at("/requestParameters/policyArn").asText();

                // This is the specific, high-value alert
                if ("arn:aws:iam::aws:policy/AdministratorAccess".equals(policyArn)) {
                    String targetName = record.at("/requestParameters/userName").asText(
                            record.at("/requestParameters/groupName").asText(
                                    record.at("/requestParameters/roleName").asText("Unknown")));

                    AlertBaseData baseData = extractBaseData(record);

                    createAndSendAlert(
                            "CRITICAL: IAM Admin Escalation",
                            "User '" + baseData.user() + "' attached AdministratorAccess policy to '" + targetName + "'",
                            baseData.ip(),
                            baseData.location(),
                            baseData.time()
                    );
                }
            }
        } catch (Exception e) { /* Silently ignore */ }
    }

    // --- NEW DETECTION RULE 9 ---
    private void detectLoginProfileCreation(JsonNode record) {
        try {
            if ("CreateLoginProfile".equals(record.at("/eventName").asText())) {
                String forUserName = record.at("/requestParameters/userName").asText("Unknown");
                AlertBaseData baseData = extractBaseData(record);

                createAndSendAlert(
                        "HIGH: IAM Login Profile Created",
                        "Console password created for user '" + forUserName + "' by '" + baseData.user() + "'. Possible backdoor.",
                        baseData.ip(),
                        baseData.location(),
                        baseData.time()
                );
            }
        } catch (Exception e) { /* Silently ignore */ }
    }

    // --- NEW DETECTION RULE 10 ---
    private void detectSecretAccess(JsonNode record) {
        try {
            if ("GetSecretValue".equals(record.at("/eventName").asText())) {
                String secretId = record.at("/requestParameters/secretId").asText("Unknown");
                AlertBaseData baseData = extractBaseData(record);

                createAndSendAlert(
                        "HIGH: Secrets Manager Access",
                        "User '" + baseData.user() + "' accessed secret '" + secretId + "'",
                        baseData.ip(),
                        baseData.location(),
                        baseData.time()
                );
            }
        } catch (Exception e) { /* Silently ignore */ }
    }
}