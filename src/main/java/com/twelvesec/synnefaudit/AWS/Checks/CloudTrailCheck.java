package com.twelvesec.synnefaudit.AWS.Checks;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.twelvesec.synnefaudit.AWS.AWSFinding;
import com.twelvesec.synnefaudit.CloudCheck;
import com.twelvesec.synnefaudit.DataWriter;
import com.twelvesec.synnefaudit.SharedDataProvider;
import com.twelvesec.synnefaudit.messages.Text;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudtrail.CloudTrailAsyncClient;
import software.amazon.awssdk.services.cloudtrail.model.*;
import software.amazon.awssdk.services.cloudwatchlogs.CloudWatchLogsAsyncClient;
import software.amazon.awssdk.services.cloudwatchlogs.model.FilterLogEventsRequest;
import software.amazon.awssdk.services.cloudwatchlogs.model.FilterLogEventsResponse;
import software.amazon.awssdk.services.cloudwatchlogs.model.FilteredLogEvent;
import software.amazon.awssdk.services.cloudwatchlogs.model.LogGroup;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
import java.util.stream.Collectors;

public class CloudTrailCheck implements CloudCheck {
    private List<TrailInfo> allTrails;
    private List<String> allS3BucketNames;
    private List<LogGroup> allLogGroups;
    private int threatDetectHours;
    private final DataWriter writer;
    private final SharedDataProvider sharedDataProvider;
    private final CloudTrailAsyncClient cloudTrail;
    private final CloudWatchLogsAsyncClient cloudWatchLogs;
    private final JsonNode config;

    public CloudTrailCheck(DataWriter writer, SharedDataProvider sharedDataProvider,
                           CloudTrailAsyncClient cloudTrail, CloudWatchLogsAsyncClient cloudWatchLogs, JsonNode config) {
        this.writer = writer;
        this.sharedDataProvider = sharedDataProvider;
        this.cloudTrail = cloudTrail;
        this.cloudWatchLogs = cloudWatchLogs;
        this.config = config;

        threatDetectHours = Integer.parseInt(config.path(("threat_detect_hours")).toString());
    }

    @Override
    public CompletableFuture<Void> runAllChecksAsync() {
        CompletableFuture<List<TrailInfo>> trails = sharedDataProvider.getAllTrails()
                .exceptionally(ex -> null);
        CompletableFuture<List<String>> s3Buckets = sharedDataProvider.getAllS3BucketNames()
                .exceptionally(ex -> null);
        CompletableFuture<List<LogGroup>> logGroups = sharedDataProvider.getAllLogGroups()
                .exceptionally(ex -> null);
        return CompletableFuture.allOf(trails, s3Buckets, logGroups)
                .thenCompose(v -> {
                    this.allTrails = trails.join();
                    this.allS3BucketNames = s3Buckets.join();
                    this.allLogGroups = logGroups.join();

                    List<Supplier<CheckResult>> checksList = List.of(
                        wrapCheck(this::checkTrailWithNoInsightSelectors,                   AWSFinding.CLOUDTRAIL_WITH_NO_INSIGHT_SELECTORS, this::reportError),
                        wrapCheck(this::checkRecentRootAccountUsage,                        AWSFinding.CLOUDTRAIL_RECENT_ROOT_ACCOUNT_USAGE, this::reportError),
                        wrapCheck(this::checkS3ObjectLevelReadLogging,                      AWSFinding.S3_OBJECT_LEVEL_READ_LOGGING, this::reportError),
                        wrapCheck(this::checkS3ObjectLevelWriteLogging,                     AWSFinding.S3_OBJECT_LEVEL_WRITE_LOGGING, this::reportError),
                        wrapCheck(this::checkCloudTrailCloudWatchIntegration,               AWSFinding.CLOUDTRAIL_CLOUDWATCH_INTEGRATION, this::reportError),
                        wrapCheck(this::checkLogGroupsWithSecretsInCloudWatchLogs,          AWSFinding.CLOUDTRAIL_LOG_GROUPS_WITH_SECRETS_IN_CLOUDWATCH_LOGS, this::reportError),
                        wrapCheck(this::checkCloudTrailEnabledInAllRegions,                 AWSFinding.CLOUDTRAIL_ENABLED_IN_ALL_REGIONS, this::reportError),
                        wrapCheck(this::checkCloudTrailLogFileValidationEnabled,            AWSFinding.CLOUDTRAIL_LOG_FILE_VALIDATION_ENABLED, this::reportError),
                        wrapCheck(this::checkCloudTrailLoggingManagementEventsInAllRegions, AWSFinding.CLOUDTRAIL_LOGGING_MANAGEMENT_EVENTS_ALL_REGIONS, this::reportError),
                        wrapCheck(this::checkCloudTrailLogsEncryptedAtRestWithKMS,          AWSFinding.CLOUDTRAIL_LOGS_ENCRYPTED_AT_REST_KMS, this::reportError),
                        wrapCheck(this::checkCloudTrailThreatDetectionEnumeration,          AWSFinding.CLOUDTRAIL_THREAT_DETECTION_ENUMERATION, this::reportError),
                        wrapCheck(this::checkCloudTrailThreatDetectionLlmJacking,           AWSFinding.CLOUDTRAIL_THREAT_DETECTION_LLM_JACKING, this::reportError),
                        wrapCheck(this::checkCloudTrailThreatDetectionPrivilegeEscalation,  AWSFinding.CLOUDTRAIL_THREAT_DETECTION_PRIVILEGE_ESCALATION, this::reportError)
                    );
                    return runChecksInList(checksList, writer);
                });
    }

    @Override
    public void reportError(CloudCheck.ErrorReport report) {
        writer.addToBuffer(report.finding(), report.message(), report.status());
    }

    private Status checkTrailWithNoInsightSelectors() {
        if (allTrails.isEmpty()) {
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_WITH_NO_INSIGHT_SELECTORS, 
                        Text.NO_CLOUDTRAIL_TRAILS_CONFIGURED_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allTrails.stream()
            .map(trail -> {
                String name = trail.name();
                Status s;
                ObjectNode r;
                try {
                    GetInsightSelectorsResponse response = cloudTrail.getInsightSelectors(
                        GetInsightSelectorsRequest.builder().trailName(name).build()
                    ).join();
                    s = Status.PASS;
                    r = MAPPER.valueToTree(response.toBuilder());
                } catch (InsightNotEnabledException e) {
                    s = Status.FAIL;
                    r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                                    Text.NO_INSIGHT_SELECTORS.toString().concat(e.getMessage()));
                } catch (Exception e) {
                    s = Status.FAIL_EXCEPTION;
                    r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                                Text.EXCEPTION.toString().concat(e.getMessage()));
                }
                Map<String,Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), s);
                inner.put(Text.RESULT.toString(), r);
                return Map.<String,Object>of(name, inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.CLOUDTRAIL_WITH_NO_INSIGHT_SELECTORS, result, status);
        return status;
    }

    private Status checkRecentRootAccountUsage() {
        Instant endTime = Instant.now();
        Instant startTime = endTime.minus(1, ChronoUnit.DAYS);
        
        LookupEventsRequest request = LookupEventsRequest.builder()
            .lookupAttributes(
                LookupAttribute.builder().attributeKey(
                    LookupAttributeKey.USERNAME).attributeValue("root").build()
                )
            .startTime(startTime)
            .endTime(endTime)
            .build();

        List<Event> rootEvents = new ArrayList<>();
        cloudTrail.lookupEventsPaginator(request)
            .subscribe(response -> rootEvents.addAll(response.events()))
            .join();

        ArrayNode resultNode = MAPPER.createArrayNode();
        if (rootEvents.isEmpty()) {
            resultNode.add(Text.NO_ROOT_ACTIVITY_FOUND.toString());
        } else {
            resultNode.add(MAPPER.valueToTree(rootEvents));
        }

        Status status = rootEvents.isEmpty() ? Status.PASS : Status.FAIL;
        writer.addToBuffer(AWSFinding.CLOUDTRAIL_RECENT_ROOT_ACCOUNT_USAGE, resultNode, status);
        return status;
    }

    private Status checkS3ObjectLevelLogging(boolean checkReadEvents, AWSFinding finding) {
        if (allS3BucketNames.isEmpty()) {
            writer.addToBuffer(finding, Text.NO_S3_BUCKETS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        if (allTrails.isEmpty()) {
            writer.addToBuffer(finding, Text.NO_CLOUDTRAIL_TRAILS_CONFIGURED_FOUND.toString(), Status.FAIL);
            return Status.FAIL;
        }

        List<Map<String, Object>> result = allS3BucketNames.stream()
            .map(bucket -> {
                Status s;
                ObjectNode r = MAPPER.createObjectNode();
                
                try {
                    boolean hasLogging = allTrails.stream()
                        .anyMatch(trail -> {
                            try {
                                GetEventSelectorsResponse eventSelectorsResponse = 
                                    sharedDataProvider.getEventSelectorsForTrail(trail.name()).join();
                                return eventSelectorsResponse.eventSelectors().stream()
                                    .anyMatch(selector -> 
                                        hasS3ObjectLoggingConfigured(selector, bucket, checkReadEvents)
                                    );
                            } catch (Exception e) {
                                return false;
                            }
                        });
                    
                    s = hasLogging ? Status.PASS : Status.FAIL;                    
                    if (hasLogging) {
                        ArrayNode trailsNode = MAPPER.valueToTree(
                            getTrailsWithObjectLevelLoggingForBucket(bucket, checkReadEvents)
                        );
                        r.put("loggingTrails", trailsNode);
                    } else {
                        r.put("reason", "No CloudTrail trail found with " 
                                      + (checkReadEvents ? "read" : "write")
                                      + " object-level logging enabled for this bucket");
                    }
                } catch (Exception e) {
                    s = Status.FAIL_EXCEPTION;
                    r.put(Text.ERROR.toString(), Text.EXCEPTION.getText().concat(e.getMessage()));
                }
                r.put("logType", checkReadEvents ? "READ" : "WRITE");
                Map<String, Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), s);
                inner.put(Text.RESULT.toString(), r);
                return Map.<String, Object>of(bucket, inner);
            })
            .collect(Collectors.toList());
        
        Status status = getOverallStatus(result);
        writer.addToBuffer(finding, result, status);
        return status;
    }

    private Status checkS3ObjectLevelReadLogging() {
        return checkS3ObjectLevelLogging(true, AWSFinding.S3_OBJECT_LEVEL_READ_LOGGING);
    }

    private Status checkS3ObjectLevelWriteLogging() {
        return checkS3ObjectLevelLogging(false, AWSFinding.S3_OBJECT_LEVEL_WRITE_LOGGING);
    }

    private boolean hasS3ObjectLoggingConfigured(EventSelector selector, String bucketName, boolean checkReadEvents) {
        boolean hasS3ObjectResources = selector.dataResources().stream()
            .anyMatch(dataResource -> 
                dataResource.type().equals("AWS::S3::Object") &&
                dataResource.values().stream()
                    .anyMatch(value -> 
                        value.equals("arn:aws:s3:::" + bucketName + "/") ||
                        value.equals("arn:aws:s3:::" + bucketName + "/*")
                    )
            );
        
        if (!hasS3ObjectResources) {
            return false;
        }

        return checkReadEvents
            ? selector.readWriteType() == ReadWriteType.READ_ONLY || selector.readWriteType() == ReadWriteType.ALL
            : selector.readWriteType() == ReadWriteType.WRITE_ONLY || selector.readWriteType() == ReadWriteType.ALL;
    }

    private List<String> getTrailsWithObjectLevelLoggingForBucket(String bucketName, boolean checkReadEvents) {
        return allTrails.stream()
            .map(TrailInfo::name)
            .filter(name -> {
                try {
                    GetEventSelectorsResponse eventSelectorsResponse = sharedDataProvider
                        .getEventSelectorsForTrail(name).join();
                    return eventSelectorsResponse.eventSelectors().stream()
                        .anyMatch(selector ->
                            hasS3ObjectLoggingConfigured(selector, bucketName, checkReadEvents)
                        );
                } catch (Exception e) {
                    return false;
                }
            })
            .collect(Collectors.toList());
    }

    private Status checkCloudTrailCloudWatchIntegration() {
        if (allTrails.isEmpty()) {
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_CLOUDWATCH_INTEGRATION, 
                            Text.NO_CLOUDTRAIL_TRAILS_CONFIGURED_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allTrails.stream()
            .map(trail -> {
                DescribeTrailsResponse describeResponse = cloudTrail.describeTrails(
                    DescribeTrailsRequest.builder().trailNameList(trail.trailARN()).build()
                ).join();
                                
                Trail trailDetails = describeResponse.trailList().getFirst();
                
                boolean hasCloudWatchIntegration = trailDetails.cloudWatchLogsLogGroupArn() != null
                                                && !trailDetails.cloudWatchLogsLogGroupArn().isEmpty();
                boolean hasProperIAMRole = trailDetails.cloudWatchLogsRoleArn() != null
                                        && !trailDetails.cloudWatchLogsRoleArn().isEmpty();
                
                Status status = !hasCloudWatchIntegration || !hasProperIAMRole ? Status.FAIL : Status.PASS;

                ObjectNode r = MAPPER.valueToTree(trailDetails.toBuilder());
                r.put("hasCloudwatchLogsIntegration", hasCloudWatchIntegration);
                r.put("hasIAMRole", hasProperIAMRole);
                
                Map<String, Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), status);
                inner.put(Text.RESULT.toString(), r);
                return Map.<String, Object>of(trail.name(), inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.CLOUDTRAIL_CLOUDWATCH_INTEGRATION, result, status);
        return status;
    }

    private Status checkLogGroupsWithSecretsInCloudWatchLogs() {
        if (allLogGroups.isEmpty()) {
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_LOG_GROUPS_WITH_SECRETS_IN_CLOUDWATCH_LOGS, 
                            Text.NO_LOG_GROUPS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<String> secretPatterns = getStringList(config.path("sensitive_keywords"));

        List<Map<String, Object>> result = allLogGroups.stream()
            .map(logGroup -> {
                String logGroupName = logGroup.logGroupName();
                
                try {
                    AtomicBoolean secretsFound = new AtomicBoolean(false);
                    List<String> matchedPattern = new ArrayList<>();
                    List<FilteredLogEvent> foundEvents = new ArrayList<>();

                    secretPatterns.stream()
                        .takeWhile(pattern -> !secretsFound.get())
                        .forEach(pattern -> {
                            FilterLogEventsRequest filterRequest = FilterLogEventsRequest.builder()
                                .logGroupName(logGroupName)
                                .filterPattern(pattern)
                                .limit(5)
                                .build();

                            FilterLogEventsResponse filterResponse = cloudWatchLogs.filterLogEvents(filterRequest).join();
                            if (!filterResponse.events().isEmpty()) {
                                secretsFound.set(true);
                                matchedPattern.add(pattern);
                                foundEvents.addAll(filterResponse.events());
                            }
                        });

                    Map<String, Object> inner = new HashMap<>();
                    
                    if (secretsFound.get()) {
                        inner.put(Text.STATUS.toString(), Status.FAIL);
                        inner.put("pattern_matched", String.join(", ",matchedPattern));
                        inner.put("events_found", foundEvents.size());
                        
                        List<Map<String, String>> sampleEvents = foundEvents.stream()
                            .limit(2)
                            .map(event -> Map.of(
                                "eventId", event.eventId() != null ? event.eventId() : "unknown",
                                "timestamp", String.valueOf(event.timestamp()),
                                "message_preview", event.message() != null ? 
                                    event.message().substring(0, Math.min(30, event.message().length())) + "..." : "null"
                            ))
                            .collect(Collectors.toList());
                        
                        inner.put("sample_events", sampleEvents);
                    } else {
                        inner.put(Text.STATUS.toString(), Status.PASS);
                    }
                    inner.put(Text.RESULT.toString(), MAPPER.valueToTree(logGroup.toBuilder()));
                    return Map.<String, Object>of(logGroupName, inner);

                } catch (Exception e) {
                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), Status.FAIL_EXCEPTION);
                    inner.put(Text.RESULT.toString(), Text.EXCEPTION.getText().concat(e.getMessage()));
                    return Map.<String, Object>of(logGroupName, inner);
                }
            })
            .collect(Collectors.toList());

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.CLOUDTRAIL_LOG_GROUPS_WITH_SECRETS_IN_CLOUDWATCH_LOGS, result, status);
        return status;
    }

    private Status checkCloudTrailEnabledInAllRegions() {
        if (allTrails.isEmpty()) {
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_ENABLED_IN_ALL_REGIONS,
                    Text.NO_CLOUDTRAIL_TRAILS_CONFIGURED_FOUND.toString(), Status.FAIL);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = Region.regions().stream()
            .map(region -> {
                String regionName = region.id();
                Status s;
                ObjectNode r = MAPPER.createObjectNode();
                try (CloudTrailAsyncClient regionalClient = CloudTrailAsyncClient.builder().region(region).build()) {
                    List<String> trailLoggingInRegion = allTrails.stream()
                        .map(trail -> {
                            try {
                                DescribeTrailsRequest requestDescr = DescribeTrailsRequest.builder().trailNameList(trail.name()).build();
                                DescribeTrailsResponse responseDescr = cloudTrail.describeTrails(requestDescr).join();
                                if (responseDescr.trailList().isEmpty()) {
                                    return null;
                                }
                                Trail trailDetails = responseDescr.trailList().getFirst();
                                boolean isMultiRegion = trailDetails.isMultiRegionTrail() != null
                                                    && trailDetails.isMultiRegionTrail();
                                String homeRegion = trailDetails.homeRegion();

                                if (!isMultiRegion && (!regionName.equalsIgnoreCase(homeRegion))) {
                                    return null;
                                }

                                GetTrailStatusRequest requestStatus = GetTrailStatusRequest.builder().name(trail.name()).build();
                                GetTrailStatusResponse responseStatus = regionalClient.getTrailStatus(requestStatus).join();
                                return responseStatus.isLogging() ? trail.name() : null;
                            } catch (Exception e) {
                                return Text.EXCEPTION.getText().concat(e.getMessage());
                            }
                        })
                        .filter(Objects::nonNull)
                        .toList();

                    boolean trailLoggingInRegionFound = !trailLoggingInRegion.isEmpty() 
                                                    && !trailLoggingInRegion.contains(Text.EXCEPTION.getText());
                    s = trailLoggingInRegionFound 
                        ? Status.PASS 
                        : !trailLoggingInRegion.contains(Text.EXCEPTION.getText())
                            ? Status.FAIL
                            : Status.FAIL_EXCEPTION;
                    r.put("region", regionName);
                    r.put("loggingEnabled", trailLoggingInRegion.toString());
                } catch (Exception e) {
                    s = Status.FAIL_EXCEPTION;
                    r.put(Text.ERROR.toString(), Text.EXCEPTION.toString().concat(e.getMessage()));
                }

                Map<String, Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), s);
                inner.put(Text.RESULT.toString(), r);
                return Map.<String, Object>of(regionName, inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.CLOUDTRAIL_ENABLED_IN_ALL_REGIONS, result, status);
        return status;
    }

    private Status checkCloudTrailLogFileValidationEnabled() {
        if (allTrails.isEmpty()) {
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_LOG_FILE_VALIDATION_ENABLED, 
                            Text.NO_CLOUDTRAIL_TRAILS_CONFIGURED_FOUND.toString(), Status.FAIL);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allTrails.stream()
            .map(trail -> {
                String name = trail.name();
                Status s;
                ObjectNode r = MAPPER.createObjectNode();
                try {
                    DescribeTrailsRequest request = DescribeTrailsRequest.builder().trailNameList(name).build();
                    DescribeTrailsResponse response = cloudTrail.describeTrails(request).join();
                    
                    Trail trailDetails = response.trailList().getFirst();
                    boolean validationEnabled = trailDetails.logFileValidationEnabled() != null 
                                            && trailDetails.logFileValidationEnabled();
                    
                    s = validationEnabled ? Status.PASS : Status.FAIL;
                    r.put("logFileValidationEnabled", validationEnabled);
                } catch (Exception e) {
                    s = Status.FAIL_EXCEPTION;
                    r.put(Text.ERROR.toString(), Text.EXCEPTION.toString().concat(e.getMessage()));
                }
                Map<String,Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), s);
                inner.put(Text.RESULT.toString(), r);
                return Map.<String,Object>of(name, inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.CLOUDTRAIL_LOG_FILE_VALIDATION_ENABLED, result, status);
        return status;
    }

    private Status checkCloudTrailLoggingManagementEventsInAllRegions() {
        if (allTrails.isEmpty()) {
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_LOGGING_MANAGEMENT_EVENTS_ALL_REGIONS, 
                            Text.NO_CLOUDTRAIL_TRAILS_CONFIGURED_FOUND.toString(), Status.FAIL);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allTrails.stream()
            .map(trail -> {
                String name = trail.name();
                Status s;
                ObjectNode r = MAPPER.createObjectNode();
                try {
                    DescribeTrailsRequest describeRequest = DescribeTrailsRequest.builder().trailNameList(name).build();
                    DescribeTrailsResponse describeResponse = cloudTrail.describeTrails(describeRequest).join();
                    
                    Trail trailDetails = describeResponse.trailList().getFirst();
                    boolean isMultiRegion = trailDetails.isMultiRegionTrail() != null 
                                        && trailDetails.isMultiRegionTrail();
                    
                    GetEventSelectorsRequest eventRequest = GetEventSelectorsRequest.builder().trailName(name).build();
                    GetEventSelectorsResponse eventResponse = cloudTrail.getEventSelectors(eventRequest).join();
                    
                    boolean hasManagementEvents = false;
                    if (eventResponse.eventSelectors() != null) {
                        hasManagementEvents = eventResponse.eventSelectors().stream()
                            .anyMatch(selector -> selector.includeManagementEvents() != null 
                                            && selector.includeManagementEvents());
                    }
                    
                    s = isMultiRegion && hasManagementEvents ? Status.PASS : Status.FAIL;
                    r.put("isMultiRegionTrail", isMultiRegion);
                    r.put("hasManagementEvents", hasManagementEvents);
                } catch (Exception e) {
                    s = Status.FAIL_EXCEPTION;
                    r.put(Text.ERROR.toString(), Text.EXCEPTION.toString().concat(e.getMessage()));
                }
                Map<String,Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), s);
                inner.put(Text.RESULT.toString(), r);
                return Map.<String,Object>of(name, inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.CLOUDTRAIL_LOGGING_MANAGEMENT_EVENTS_ALL_REGIONS, result, status);
        return status;
    }

    private Status checkCloudTrailLogsEncryptedAtRestWithKMS() {
        if (allTrails.isEmpty()) {
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_LOGS_ENCRYPTED_AT_REST_KMS, 
                            Text.NO_CLOUDTRAIL_TRAILS_CONFIGURED_FOUND.toString(), Status.FAIL);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allTrails.stream()
            .map(trail -> {
                String name = trail.name();
                Status s;
                ObjectNode r = MAPPER.createObjectNode();
                try {
                    DescribeTrailsRequest request = DescribeTrailsRequest.builder().trailNameList(name).build();
                    DescribeTrailsResponse response = cloudTrail.describeTrails(request).join();
                    
                    Trail trailDetails = response.trailList().getFirst();
                    boolean hasKmsKey = trailDetails.kmsKeyId() != null 
                                    && !trailDetails.kmsKeyId().isEmpty();
                    
                    s = hasKmsKey ? Status.PASS : Status.FAIL;
                    r.put("encryptionEnabled", hasKmsKey);
                    r.put("kmsKeyId", trailDetails.kmsKeyId());
                } catch (Exception e) {
                    s = Status.FAIL_EXCEPTION;
                    r.put(Text.ERROR.toString(), Text.EXCEPTION.toString().concat(e.getMessage()));
                }
                Map<String,Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), s);
                inner.put(Text.RESULT.toString(), r);
                return Map.<String,Object>of(name, inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.CLOUDTRAIL_LOGS_ENCRYPTED_AT_REST_KMS, result, status);
        return status;
    }

    private Status checkCloudTrailThreatDetectionEnumeration() {
        List<String> enumerationActions = getStringList(config.path("enumeration_actions"));
        Instant startTime = Instant.now().minus(threatDetectHours, ChronoUnit.HOURS);
        double thresholdRatio = Double.parseDouble(config.path(("threshold_enumeration_ratio")).toString());

        try {
            Map<String, Set<String>> actorActions = new HashMap<>();
            String nextToken = null;

            do {
                LookupEventsRequest.Builder reqBuilder = LookupEventsRequest.builder()
                        .startTime(startTime)
                        .endTime(Instant.now());
                if (nextToken != null) {
                    reqBuilder.nextToken(nextToken);
                }

                LookupEventsResponse response = cloudTrail.lookupEvents(reqBuilder.build()).join();
                for (Event event : response.events()) {
                    String eventName = event.eventName();
                    if (eventName != null && enumerationActions.contains(eventName)) {
                        String actor = event.username() != null ? event.username() : "unknown";
                        actorActions.computeIfAbsent(actor, k -> new HashSet<>()).add(eventName);
                    }
                }
                nextToken = response.nextToken();
            } while (nextToken != null);

            if (actorActions.isEmpty()) {
                writer.addToBuffer(AWSFinding.CLOUDTRAIL_THREAT_DETECTION_ENUMERATION,
                        Text.NO_CLOUDTRAIL_ENUMERATION_DETECTED.toString(), Status.PASS);
                return Status.PASS;
            }

            int thresholdCount = (int) Math.ceil(enumerationActions.size() * thresholdRatio);
            List<Map<String, Object>> result = actorActions.entrySet().stream()
                    .map(entry -> {
                        String actor = entry.getKey();
                        Set<String> actions = entry.getValue();
                        boolean threatDetected = actions.size() >= thresholdCount;
                        Status s = threatDetected ? Status.FAIL : Status.PASS;

                        ObjectNode r = MAPPER.createObjectNode();
                        r.put("actor", actor);
                        r.put("distinctActionsCount", actions.size());
                        r.put("threshold", thresholdCount);
                        r.set("actions", MAPPER.valueToTree(actions));

                        Map<String, Object> inner = new HashMap<>();
                        inner.put(Text.STATUS.toString(), s);
                        inner.put(Text.RESULT.toString(), r);
                        return Map.<String, Object>of(actor, inner);
                    })
                    .toList();

            Status status = getOverallStatus(result);
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_THREAT_DETECTION_ENUMERATION, result, status);
            return status;
        } catch (Exception e) {
            ObjectNode r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                    Text.EXCEPTION.toString().concat(e.getMessage()));
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_THREAT_DETECTION_ENUMERATION, r, Status.FAIL_EXCEPTION);
            return Status.FAIL_EXCEPTION;
        }
    }

    private Status checkCloudTrailThreatDetectionLlmJacking() {
        int thresholdCount  = Integer.parseInt(config.path(("threshold_llm")).toString());
        List<String> llmJackingActions = getStringList(config.path("llm_jacking_actions"));
        Instant startTime = Instant.now().minus(threatDetectHours, ChronoUnit.HOURS);

        try {
            Map<String, Set<String>> actorActions = new HashMap<>();
            String nextToken = null;

            do {
                LookupEventsRequest.Builder reqBuilder = LookupEventsRequest.builder()
                        .startTime(startTime)
                        .endTime(Instant.now());
                if (nextToken != null) {
                    reqBuilder.nextToken(nextToken);
                }

                LookupEventsResponse response = cloudTrail.lookupEvents(reqBuilder.build()).join();
                for (Event event : response.events()) {
                    String eventName = event.eventName();
                    if (eventName != null && llmJackingActions.contains(eventName)) {
                        String actor = event.username() != null ? event.username() : "unknown";
                        actorActions.computeIfAbsent(actor, k -> new HashSet<>()).add(eventName);
                    }
                }
                nextToken = response.nextToken();
            } while (nextToken != null);

            if (actorActions.isEmpty()) {
                writer.addToBuffer(AWSFinding.CLOUDTRAIL_THREAT_DETECTION_LLM_JACKING,
                        Text.NO_CLOUDTRAIL_LLM_JACKING_DETECTED.toString(), Status.PASS);
                return Status.PASS;
            }

            List<Map<String, Object>> result = actorActions.entrySet().stream()
                    .map(entry -> {
                        String actor = entry.getKey();
                        Set<String> actions = entry.getValue();
                        boolean threatDetected = actions.size() >= thresholdCount;
                        Status s = threatDetected ? Status.FAIL : Status.PASS;

                        ObjectNode r = MAPPER.createObjectNode();
                        r.put("actor", actor);
                        r.put("distinctActionsCount", actions.size());
                        r.put("threshold", thresholdCount);
                        r.set("actions", MAPPER.valueToTree(actions));

                        Map<String, Object> inner = new HashMap<>();
                        inner.put(Text.STATUS.toString(), s);
                        inner.put(Text.RESULT.toString(), r);
                        return Map.<String, Object>of(actor, inner);
                    })
                    .toList();

            Status status = getOverallStatus(result);
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_THREAT_DETECTION_LLM_JACKING, result, status);
            return status;
        } catch (Exception e) {
            ObjectNode r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                    Text.EXCEPTION.toString().concat(e.getMessage()));
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_THREAT_DETECTION_LLM_JACKING, r, Status.FAIL_EXCEPTION);
            return Status.FAIL_EXCEPTION;
        }
    }

    private Status checkCloudTrailThreatDetectionPrivilegeEscalation() {
        List<String> privEscActions = getStringList(config.path("priv_esc_actions"));
        int thresholdCount  = Integer.parseInt(config.path(("threshold_privesc")).toString());
        Instant startTime = Instant.now().minus(threatDetectHours, ChronoUnit.HOURS);

        try {
            Map<String, Set<String>> actorActions = new HashMap<>();
            String nextToken = null;

            do {
                LookupEventsRequest.Builder reqBuilder = LookupEventsRequest.builder()
                        .startTime(startTime)
                        .endTime(Instant.now());
                if (nextToken != null) {
                    reqBuilder.nextToken(nextToken);
                }

                LookupEventsResponse response = cloudTrail.lookupEvents(reqBuilder.build()).join();
                for (Event event : response.events()) {
                    String eventName = event.eventName();
                    if (eventName != null && privEscActions.contains(eventName)) {
                        String actor = event.username() != null ? event.username() : "unknown";
                        actorActions.computeIfAbsent(actor, k -> new HashSet<>()).add(eventName);
                    }
                }
                nextToken = response.nextToken();
            } while (nextToken != null);

            if (actorActions.isEmpty()) {
                writer.addToBuffer(AWSFinding.CLOUDTRAIL_THREAT_DETECTION_PRIVILEGE_ESCALATION,
                        Text.NO_CLOUDTRAIL_PRIV_ESC_DETECTED.toString(), Status.PASS);
                return Status.PASS;
            }

            List<Map<String, Object>> result = actorActions.entrySet().stream()
                    .map(entry -> {
                        String actor = entry.getKey();
                        Set<String> actions = entry.getValue();
                        boolean threatDetected = actions.size() >= thresholdCount;
                        Status s = threatDetected ? Status.FAIL : Status.PASS;

                        ObjectNode r = MAPPER.createObjectNode();
                        r.put("actor", actor);
                        r.put("distinctActionsCount", actions.size());
                        r.put("threshold", thresholdCount);
                        r.set("actions", MAPPER.valueToTree(actions));

                        Map<String, Object> inner = new HashMap<>();
                        inner.put(Text.STATUS.toString(), s);
                        inner.put(Text.RESULT.toString(), r);
                        return Map.<String, Object>of(actor, inner);
                    })
                    .toList();

            Status status = getOverallStatus(result);
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_THREAT_DETECTION_PRIVILEGE_ESCALATION, result, status);
            return status;
        } catch (Exception e) {
            ObjectNode r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                    Text.EXCEPTION.toString().concat(e.getMessage()));
            writer.addToBuffer(AWSFinding.CLOUDTRAIL_THREAT_DETECTION_PRIVILEGE_ESCALATION, r, Status.FAIL_EXCEPTION);
            return Status.FAIL_EXCEPTION;
        }
    }
}
