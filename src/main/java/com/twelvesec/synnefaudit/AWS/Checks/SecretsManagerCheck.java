package com.twelvesec.synnefaudit.AWS.Checks;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.twelvesec.synnefaudit.AWS.AWSFinding;
import com.twelvesec.synnefaudit.CloudCheck;
import com.twelvesec.synnefaudit.DataWriter;
import com.twelvesec.synnefaudit.SharedDataProvider;
import com.twelvesec.synnefaudit.messages.Text;
import software.amazon.awssdk.services.athena.model.*;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerAsyncClient;
import software.amazon.awssdk.services.secretsmanager.model.*;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;
import java.util.stream.StreamSupport;

public class SecretsManagerCheck implements CloudCheck {
    private List<SecretListEntry> allSecrets;
    private final DataWriter writer;
    private final SharedDataProvider sharedDataProvider;
    private final SecretsManagerAsyncClient secretsmanager;

    public SecretsManagerCheck(DataWriter writer, SharedDataProvider sharedDataProvider, SecretsManagerAsyncClient secretsmanager) {
        this.writer = writer;
        this.sharedDataProvider = sharedDataProvider;
        this.secretsmanager = secretsmanager;
    }

    @Override
    public CompletableFuture<Void> runAllChecksAsync() {
        CompletableFuture<List<SecretListEntry>> secrets = sharedDataProvider.getAllSecrets()
                .exceptionally(ex -> null);
        return secrets.thenCompose(s -> {
            this.allSecrets = s;

            List<Supplier<CheckResult>> checksList = List.of(
                    wrapCheck(this::checkSecretManagerSecretsWithRotationDisabled,  AWSFinding.SECRETS_MANAGER_SECRETS_ROTATION_DISABLED, this::reportError),
                    wrapCheck(this::checkSecretManagerSecretsPubliclyAccessible,    AWSFinding.SECRETS_MANAGER_SECRETS_PUBLICLY_ACCESSIBLE, this::reportError),
                    wrapCheck(this::checkSecretManagerSecretsUnused,                AWSFinding.SECRETS_MANAGER_SECRETS_UNUSED, this::reportError),
                    wrapCheck(this::checkSecretManagerSecretsRotatedPeriodically,   AWSFinding.SECRETS_MANAGER_SECRETS_NOT_ROTATED_PERIODICALLY, this::reportError)
            );
            return runChecksInList(checksList, writer);
        });
    }

    @Override
    public void reportError(CloudCheck.ErrorReport report) {
        writer.addToBuffer(report.finding(), report.message(), report.status());
    }

    private Status checkSecretManagerSecretsWithRotationDisabled() {
        if (allSecrets.isEmpty()) {
            writer.addToBuffer(AWSFinding.SECRETS_MANAGER_SECRETS_ROTATION_DISABLED,
                    Text.NO_SECRETS_MANAGER_SECRETS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allSecrets.stream()
                .map(secret -> {
                    String name = secret.name();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeSecretResponse response = secretsmanager.describeSecret(
                                DescribeSecretRequest.builder().secretId(name).build()
                        ).join();
                        boolean violation = response.rotationEnabled() == null || !response.rotationEnabled();
                        s = violation ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(response.toBuilder());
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
        writer.addToBuffer(AWSFinding.SECRETS_MANAGER_SECRETS_ROTATION_DISABLED, result, status);
        return status;
    }

    private Status checkSecretManagerSecretsPubliclyAccessible() {
        if (allSecrets.isEmpty()) {
            writer.addToBuffer(AWSFinding.SECRETS_MANAGER_SECRETS_PUBLICLY_ACCESSIBLE,
                    Text.NO_SECRETS_MANAGER_SECRETS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allSecrets.stream()
                .map(secret -> {
                    String name = secret.name();
                    Status s;
                    ObjectNode r;
                    try {
                        GetResourcePolicyResponse response = secretsmanager.getResourcePolicy(
                                GetResourcePolicyRequest.builder().secretId(name).build()
                        ).join();

                        String rawPolicy = response.resourcePolicy();
                        if (rawPolicy == null || rawPolicy.isBlank()) {
                            s = Status.PASS;
                            r = MAPPER.valueToTree(response.toBuilder());
                        } else {
                            ObjectNode policyNode = (ObjectNode) MAPPER.readTree(rawPolicy);
                            ArrayNode statements = Optional.ofNullable(policyNode.get("Statement"))
                                    .map(n -> n.isArray() ? (ArrayNode) n : MAPPER.createArrayNode().add(n))
                                    .orElseGet(MAPPER::createArrayNode);

                            boolean isPublic = StreamSupport.stream(statements.spliterator(), false)
                                    .anyMatch(stmt -> {
                                        boolean isAllow = "Allow".equalsIgnoreCase(stmt.path("Effect").asText());
                                        JsonNode principal = stmt.path("Principal");
                                        boolean hasWildcardPrincipal = "*".equals(principal.asText())
                                                || "*".equals(principal.path("AWS").asText())
                                                || (principal.path("AWS").isArray() && StreamSupport.stream(principal.path("AWS").spliterator(), false)
                                                .anyMatch(p -> "*".equals(p.asText())));
                                        boolean hasCondition = stmt.has("Condition") && !stmt.get("Condition").isEmpty();
                                        return isAllow && hasWildcardPrincipal && !hasCondition;
                                    });

                            s = isPublic ? Status.FAIL : Status.PASS;
                            r = policyNode;
                        }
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
        writer.addToBuffer(AWSFinding.SECRETS_MANAGER_SECRETS_PUBLICLY_ACCESSIBLE, result, status);
        return status;
    }

    private Status checkSecretManagerSecretsUnused() {
        if (allSecrets.isEmpty()) {
            writer.addToBuffer(AWSFinding.SECRETS_MANAGER_SECRETS_UNUSED,
                    Text.NO_SECRETS_MANAGER_SECRETS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        Instant threshold = Instant.now().minus(90, ChronoUnit.DAYS);

        List<Map<String, Object>> result = allSecrets.stream()
                .map(secret -> {
                    String name = secret.name();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeSecretResponse response = secretsmanager.describeSecret(
                                DescribeSecretRequest.builder().secretId(name).build()
                        ).join();

                        Instant lastAccessed = response.lastAccessedDate();
                        boolean unused = lastAccessed == null || lastAccessed.isBefore(threshold);
                        s = unused ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(response.toBuilder());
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
        writer.addToBuffer(AWSFinding.SECRETS_MANAGER_SECRETS_UNUSED, result, status);
        return status;
    }

    private Status checkSecretManagerSecretsRotatedPeriodically() {
        if (allSecrets.isEmpty()) {
            writer.addToBuffer(AWSFinding.SECRETS_MANAGER_SECRETS_NOT_ROTATED_PERIODICALLY,
                    Text.NO_SECRETS_MANAGER_SECRETS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        Instant threshold = Instant.now().minus(90, ChronoUnit.DAYS);

        List<Map<String, Object>> result = allSecrets.stream()
                .map(secret -> {
                    String name = secret.name();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeSecretResponse response = secretsmanager.describeSecret(
                                DescribeSecretRequest.builder().secretId(name).build()
                        ).join();

                        boolean rotationDisabled = response.rotationEnabled() == null || !response.rotationEnabled();
                        Instant lastRotated = response.lastRotatedDate() != null
                                ? response.lastRotatedDate()
                                : response.createdDate();
                        boolean overdue = lastRotated == null || lastRotated.isBefore(threshold);

                        s = (rotationDisabled || overdue) ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(name, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.SECRETS_MANAGER_SECRETS_NOT_ROTATED_PERIODICALLY, result, status);
        return status;
    }
}
