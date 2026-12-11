package com.twelvesec.synnefaudit.AWS.Checks;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.twelvesec.synnefaudit.AWS.AWSFinding;
import com.twelvesec.synnefaudit.CloudCheck;
import com.twelvesec.synnefaudit.DataWriter;
import com.twelvesec.synnefaudit.SharedDataProvider;
import com.twelvesec.synnefaudit.messages.Text;
import software.amazon.awssdk.services.elasticloadbalancingv2.ElasticLoadBalancingV2AsyncClient;
import software.amazon.awssdk.services.elasticloadbalancingv2.model.*;
import software.amazon.awssdk.services.wafv2.Wafv2AsyncClient;
import software.amazon.awssdk.services.wafv2.model.GetWebAclForResourceRequest;
import software.amazon.awssdk.services.wafv2.model.GetWebAclForResourceResponse;
import software.amazon.awssdk.services.wafv2.model.WafNonexistentItemException;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;
import java.util.stream.Collectors;

public class ELBv2Check implements CloudCheck {
    private List<LoadBalancer> allLoadBalancers;
    private final DataWriter writer;
    private final SharedDataProvider sharedDataProvider;
    private final ElasticLoadBalancingV2AsyncClient elb;
    private final Wafv2AsyncClient waf;
    private final JsonNode config;

    private final Map<String, String> TLS_1_2_OR_HIGHER_POLICIES;

    public ELBv2Check(DataWriter writer, SharedDataProvider sharedDataProvider,
                      ElasticLoadBalancingV2AsyncClient elb, Wafv2AsyncClient waf, JsonNode config) {
        this.writer = writer;
        this.sharedDataProvider = sharedDataProvider;
        this.elb = elb;
        this.waf = waf;
        this.config = config;

        TLS_1_2_OR_HIGHER_POLICIES = getStringMap(config.path("tls_1_2_or_higher_policies"));
    }

    @Override
    public CompletableFuture<Void> runAllChecksAsync() {
        CompletableFuture<List<LoadBalancer>> loadBalancers = sharedDataProvider.getAllLoadBalancersV2()
                .exceptionally(ex -> null);

        return loadBalancers.thenCompose(lb -> {
            this.allLoadBalancers = lb;

            List<Supplier<CheckResult>> checksList = List.of(
                    wrapCheck(this::checkELBWithNoWAFACLAttached,                            AWSFinding.ELBV2_WITHOUT_WAF_ACL_ATTACHED, this::reportError),
                    wrapCheck(this::checkELBALBWithAccessLoggingDisabled,                    AWSFinding.ELBV2_ALBS_ACCESS_LOGGING_DISABLED, this::reportError),
                    wrapCheck(this::checkELBWithDeletionProtectionDisabled,                  AWSFinding.ELBV2_DELETION_PROTECTION_DISABLED, this::reportError),
                    wrapCheck(this::checkELBListenerWithoutSSLFound,                         AWSFinding.ELBV2_LISTENER_WITHOUT_SSL, this::reportError),
                    wrapCheck(this::checkPubliclyAccessibleLoadBalancers,                    AWSFinding.PUBLICLY_ACCESSIBLE_LOAD_BALANCERS_V2, this::reportError),
                    wrapCheck(this::checkAlbsDefensiveMitigationButNotDroppingInvalidHeaders,AWSFinding.ELBV2_ALBS_DEFENSIVE_MITIGATION_NOT_DROPPING_HEADERS, this::reportError),
                    wrapCheck(this::checkELBWithoutListeners,                                AWSFinding.ELBV2_WITHOUT_LISTENERS, this::reportError),
                    wrapCheck(this::checkUnusedElasticLoadBalancersDeleted,                  AWSFinding.UNUSED_ELASTIC_LOAD_BALANCERS_V2_EXIST, this::reportError),
                    wrapCheck(this::checkELBSecureSSLPolicies,                               AWSFinding.ELBV2_SECURE_SSL_POLICIES, this::reportError),
                    wrapCheck(this::checkELBAccessLogsS3Enabled,                             AWSFinding.ELBV2_ACCESS_LOGS_S3_ENABLED, this::reportError),
                    wrapCheck(this::checkELBOnlyHttpsOrSslListeners,                         AWSFinding.ELBV2_ONLY_HTTPS_OR_SSL_LISTENERS, this::reportError),
                    wrapCheck(this::checkELBv2CrossZoneLoadBalancingEnabled,                 AWSFinding.ELBV2_CROSS_ZONE_LOAD_BALANCING_ENABLED, this::reportError),
                    wrapCheck(this::checkELBv2MultipleAZConfigured,                          AWSFinding.ELBV2_MULTIPLE_AZ_CONFIGURED, this::reportError),
                    wrapCheck(this::checkELBv2NlbTlsTerminationEnabled,                      AWSFinding.ELBV2_NLB_TLS_TERMINATION_ENABLED, this::reportError),
                    wrapCheck(this::checkELBv2FipsTlsSecurityPolicy,                         AWSFinding.ELBV2_FIPS_TLS_SECURITY_POLICY, this::reportError),
                    wrapCheck(this::checkELBv2PostQuantumTlsSecurityPolicy,                  AWSFinding.ELBV2_POST_QUANTUM_TLS_SECURITY_POLICY, this::reportError)
            );
            return runChecksInList(checksList, writer);
        });
    }

    @Override
    public void reportError(CloudCheck.ErrorReport report) {
        writer.addToBuffer(report.finding(), report.message(), report.status());
    }

    private Status checkELBWithNoWAFACLAttached() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_WITHOUT_WAF_ACL_ATTACHED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        GetWebAclForResourceResponse response = waf.getWebACLForResource(
                                GetWebAclForResourceRequest.builder().resourceArn(arn).build()
                        ).join();
                        s = Status.PASS;
                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (WafNonexistentItemException e) {
                        s = Status.FAIL;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String,Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String,Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_WITHOUT_WAF_ACL_ATTACHED, result, status);
        return status;
    }

    private Status checkELBALBWithAccessLoggingDisabled() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_ALBS_ACCESS_LOGGING_DISABLED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allLoadBalancers.stream()
                .filter(lb -> lb.type() == LoadBalancerTypeEnum.APPLICATION)
                .map(lb -> {
                    Status s;
                    ObjectNode r;
                    String arn = lb.loadBalancerArn();
                    try {
                        DescribeLoadBalancerAttributesResponse response =
                                elb.describeLoadBalancerAttributes(
                                        DescribeLoadBalancerAttributesRequest.builder().loadBalancerArn(arn).build()
                                ).join();

                        boolean violation = response.attributes().stream()
                                .filter(attr -> "access_logs.s3.enabled".equals(attr.key()))
                                .anyMatch(attr -> "false".equalsIgnoreCase(attr.value()));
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
                    return Map.<String,Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_ALBS_ACCESS_LOGGING_DISABLED, result, status);
        return status;
    }

    private Status checkELBWithDeletionProtectionDisabled() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_DELETION_PROTECTION_DISABLED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    Status s;
                    ObjectNode r;
                    String arn;
                    try {
                        arn = lb.loadBalancerArn();
                        DescribeLoadBalancerAttributesResponse response =
                                elb.describeLoadBalancerAttributes(
                                        DescribeLoadBalancerAttributesRequest.builder().loadBalancerArn(arn).build()
                                ).join();
                        boolean violation = response.attributes().stream()
                                .filter(attribute -> "deletion_protection.enabled".equals(attribute.key()))
                                .anyMatch(attribute -> "false".equalsIgnoreCase(attribute.value()));
                        s = violation ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        arn = "UNKNOWN";
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String,Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String,Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_DELETION_PROTECTION_DISABLED, result, status);
        return status;
    }

    private Status checkELBListenerWithoutSSLFound() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_LISTENER_WITHOUT_SSL,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    Status s;
                    ObjectNode r;
                    String arn = lb.loadBalancerArn();
                    try {
                        DescribeListenersResponse response = elb.describeListeners(
                                DescribeListenersRequest.builder().loadBalancerArn(arn).build()
                        ).join();

                        boolean violation = response.listeners().stream()
                                .anyMatch(listener -> {
                                    String protocol = listener.protocolAsString();
                                    boolean isSecure = "HTTPS".equalsIgnoreCase(protocol)
                                            || "TLS".equalsIgnoreCase(protocol);
                                    boolean hasCerts = listener.certificates() != null
                                            && !listener.certificates().isEmpty();
                                    return !(isSecure && hasCerts);
                                });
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
                    return Map.<String,Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_LISTENER_WITHOUT_SSL, result, status);
        return status;
    }

    private Status checkPubliclyAccessibleLoadBalancers() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.PUBLICLY_ACCESSIBLE_LOAD_BALANCERS_V2,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    Status s;
                    ObjectNode r;
                    String name= lb.loadBalancerName();
                    try {
                        String scheme = lb.scheme().toString();
                        s = "internet-facing".equalsIgnoreCase(scheme) ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(lb.toBuilder());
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
        writer.addToBuffer(AWSFinding.PUBLICLY_ACCESSIBLE_LOAD_BALANCERS_V2, result, status);
        return status;
    }

    private Status checkAlbsDefensiveMitigationButNotDroppingInvalidHeaders() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_ALBS_DEFENSIVE_MITIGATION_NOT_DROPPING_HEADERS,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeLoadBalancerAttributesResponse response = elb.describeLoadBalancerAttributes(
                                DescribeLoadBalancerAttributesRequest.builder().loadBalancerArn(arn).build()
                        ).join();
                        Map<String,String> attrs = response.attributes().stream()
                                .collect(Collectors.toMap(LoadBalancerAttribute::key, LoadBalancerAttribute::value));

                        String desyncMode = attrs.getOrDefault(
                                "routing.http.desync_mitigation_mode",
                                "NONE"
                        );
                        boolean dropInvalid = Boolean.parseBoolean(
                                attrs.getOrDefault(
                                        "routing.http.drop_invalid_header_fields.enabled",
                                        "false"
                                )
                        );
                        boolean violation = "defensive".equalsIgnoreCase(desyncMode) && !dropInvalid;

                        s = violation ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String,Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_ALBS_DEFENSIVE_MITIGATION_NOT_DROPPING_HEADERS, result, status);
        return status;
    }

    private Status checkELBWithoutListeners() {
        if (allLoadBalancers == null || allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_WITHOUT_LISTENERS,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    Status s;
                    ObjectNode r = MAPPER.createObjectNode();

                    try {
                        DescribeListenersResponse listenersResponse = elb.describeListeners(
                                DescribeListenersRequest.builder()
                                        .loadBalancerArn(lb.loadBalancerArn())
                                        .build()
                        ).join();

                        List<Listener> listeners = listenersResponse.listeners();
                        boolean hasListeners = !listeners.isEmpty();

                        s = hasListeners ? Status.PASS : Status.FAIL;

                        r = MAPPER.valueToTree(lb.toBuilder());
                        r.put("listenerCount", listeners.size());

                        if (!listeners.isEmpty()) {
                            ArrayNode listenersNode = MAPPER.valueToTree(
                                    listeners.stream()
                                            .map(listener -> Map.of(
                                                    "listenerArn", listener.listenerArn(),
                                                    "port", listener.port(),
                                                    "protocol", listener.protocolAsString()
                                            ))
                                            .collect(Collectors.toList())
                            );
                            r.put("listeners", listenersNode);
                        }

                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r.put(Text.ERROR.toString(), Text.EXCEPTION.toString().concat(e.getMessage()));
                    }
                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(lb.loadBalancerArn(), inner);
                })
                .collect(Collectors.toList());

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_WITHOUT_LISTENERS, result, status);
        return status;
    }

    private Status checkUnusedElasticLoadBalancersDeleted() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.UNUSED_ELASTIC_LOAD_BALANCERS_V2_EXIST,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeTargetGroupsResponse tgResponse = elb.describeTargetGroups(
                                DescribeTargetGroupsRequest.builder().loadBalancerArn(arn).build()
                        ).join();

                        boolean hasActiveTargets = tgResponse.targetGroups().stream()
                                .anyMatch(tg -> {
                                    DescribeTargetHealthResponse healthResponse = elb.describeTargetHealth(
                                            DescribeTargetHealthRequest.builder().targetGroupArn(tg.targetGroupArn()).build()
                                    ).join();
                                    return healthResponse.targetHealthDescriptions().stream()
                                            .anyMatch(thd -> "healthy".equals(thd.targetHealth().stateAsString()));
                                });

                        s = hasActiveTargets ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(lb.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(), Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String,Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String,Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.UNUSED_ELASTIC_LOAD_BALANCERS_V2_EXIST, result, status);
        return status;
    }

    private Status checkELBSecureSSLPolicies() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_SECURE_SSL_POLICIES,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeListenersResponse response = elb.describeListeners(
                                DescribeListenersRequest.builder().loadBalancerArn(arn).build()
                        ).join();

                        boolean violation = response.listeners().stream()
                                .filter(listener -> {
                                    String protocol = listener.protocolAsString();
                                    return "HTTPS".equalsIgnoreCase(protocol) || "TLS".equalsIgnoreCase(protocol);
                                })
                                .anyMatch(listener -> !isTls12OrHigherPolicy(listener.sslPolicy()));

                        s = violation ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_SECURE_SSL_POLICIES, result, status);
        return status;
    }

    private boolean isTls12OrHigherPolicy(String sslPolicy) {
        if (sslPolicy == null || sslPolicy.isEmpty() || TLS_1_2_OR_HIGHER_POLICIES == null) {
            return false;
        }
        return TLS_1_2_OR_HIGHER_POLICIES.values().stream()
                .anyMatch(policies -> policies != null && policies.contains(sslPolicy));
    }

    private Status checkELBAccessLogsS3Enabled() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_ACCESS_LOGS_S3_ENABLED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeLoadBalancerAttributesResponse response = elb.describeLoadBalancerAttributes(
                                DescribeLoadBalancerAttributesRequest.builder().loadBalancerArn(arn).build()
                        ).join();

                        boolean logsEnabled = response.attributes().stream()
                                .filter(attr -> "access_logs.s3.enabled".equals(attr.key()))
                                .anyMatch(attr -> "true".equalsIgnoreCase(attr.value()));

                        s = logsEnabled ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_ACCESS_LOGS_S3_ENABLED, result, status);
        return status;
    }

    private Status checkELBOnlyHttpsOrSslListeners() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_ONLY_HTTPS_OR_SSL_LISTENERS,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeListenersResponse response = elb.describeListeners(
                                DescribeListenersRequest.builder().loadBalancerArn(arn).build()
                        ).join();

                        List<Listener> listeners = response.listeners();

                        if (listeners.isEmpty()) {
                            s = Status.FAIL;
                        } else {
                            boolean allSecureOrRedirect = listeners.stream().allMatch(listener -> {
                                String protocol = listener.protocolAsString();
                                if ("HTTPS".equalsIgnoreCase(protocol) || "SSL".equalsIgnoreCase(protocol) || "TLS".equalsIgnoreCase(protocol)) {
                                    return true;
                                }
                                if ("HTTP".equalsIgnoreCase(protocol)) {
                                    return listener.defaultActions().stream().anyMatch(action -> {
                                        if (action.type() == ActionTypeEnum.REDIRECT && action.redirectConfig() != null) {
                                            RedirectActionConfig redirect = action.redirectConfig();
                                            return "HTTPS".equalsIgnoreCase(redirect.protocol()) || "443".equals(redirect.port());
                                        }
                                        return false;
                                    });
                                }
                                return false;
                            });
                            s = allSecureOrRedirect ? Status.PASS : Status.FAIL;
                        }

                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_ONLY_HTTPS_OR_SSL_LISTENERS, result, status);
        return status;
    }

    private Status checkELBv2CrossZoneLoadBalancingEnabled() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_CROSS_ZONE_LOAD_BALANCING_ENABLED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .filter(lb -> lb.type() == LoadBalancerTypeEnum.NETWORK || lb.type() == LoadBalancerTypeEnum.GATEWAY)
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeLoadBalancerAttributesResponse response = elb.describeLoadBalancerAttributes(
                                DescribeLoadBalancerAttributesRequest.builder().loadBalancerArn(arn).build()
                        ).join();

                        boolean crossZone = response.attributes().stream()
                                .filter(attr -> "load_balancing.cross_zone.enabled".equals(attr.key()))
                                .anyMatch(attr -> "true".equalsIgnoreCase(attr.value()));

                        s = crossZone ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_CROSS_ZONE_LOAD_BALANCING_ENABLED, result, status);
        return status;
    }

    private Status checkELBv2MultipleAZConfigured() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_MULTIPLE_AZ_CONFIGURED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        boolean multiAz = lb.availabilityZones() != null && lb.availabilityZones().size() > 1;
                        s = multiAz ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(lb.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_MULTIPLE_AZ_CONFIGURED, result, status);
        return status;
    }

    private Status checkELBv2NlbTlsTerminationEnabled() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_NLB_TLS_TERMINATION_ENABLED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .filter(lb -> lb.type() == LoadBalancerTypeEnum.NETWORK)
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeListenersResponse response = elb.describeListeners(
                                DescribeListenersRequest.builder().loadBalancerArn(arn).build()
                        ).join();

                        boolean hasTls = response.listeners().stream()
                                .anyMatch(listener -> "TLS".equalsIgnoreCase(listener.protocolAsString()));

                        s = hasTls ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_NLB_TLS_TERMINATION_ENABLED, result, status);
        return status;
    }

    private Status checkELBv2FipsTlsSecurityPolicy() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_FIPS_TLS_SECURITY_POLICY,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeListenersResponse response = elb.describeListeners(
                                DescribeListenersRequest.builder().loadBalancerArn(arn).build()
                        ).join();

                        List<Listener> secureListeners = response.listeners().stream()
                                .filter(l -> "HTTPS".equalsIgnoreCase(l.protocolAsString()) || "TLS".equalsIgnoreCase(l.protocolAsString()))
                                .toList();

                        if (secureListeners.isEmpty()) {
                            s = Status.NOT_APPLICABLE;
                        } else {
                            boolean allFips = secureListeners.stream()
                                    .allMatch(l -> l.sslPolicy() != null && l.sslPolicy().toUpperCase().contains("FIPS"));
                            s = allFips ? Status.PASS : Status.FAIL;
                        }

                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_FIPS_TLS_SECURITY_POLICY, result, status);
        return status;
    }

    private Status checkELBv2PostQuantumTlsSecurityPolicy() {
        if (allLoadBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELBV2_POST_QUANTUM_TLS_SECURITY_POLICY,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allLoadBalancers.stream()
                .map(lb -> {
                    String arn = lb.loadBalancerArn();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeListenersResponse response = elb.describeListeners(
                                DescribeListenersRequest.builder().loadBalancerArn(arn).build()
                        ).join();

                        List<Listener> secureListeners = response.listeners().stream()
                                .filter(l -> "HTTPS".equalsIgnoreCase(l.protocolAsString()) || "TLS".equalsIgnoreCase(l.protocolAsString()))
                                .toList();

                        if (secureListeners.isEmpty()) {
                            s = Status.NOT_APPLICABLE;
                        } else {
                            boolean allPq = secureListeners.stream()
                                    .allMatch(l -> l.sslPolicy() != null && (l.sslPolicy().toUpperCase().contains("-PQ-") || l.sslPolicy().toUpperCase().endsWith("-PQ")));
                            s = allPq ? Status.PASS : Status.FAIL;
                        }

                        r = MAPPER.valueToTree(response.toBuilder());
                    } catch (Exception e) {
                        s = Status.FAIL_EXCEPTION;
                        r = MAPPER.createObjectNode().put(Text.ERROR.toString(),
                                Text.EXCEPTION.toString().concat(e.getMessage()));
                    }

                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), r);
                    return Map.<String, Object>of(arn, inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.ELBV2_POST_QUANTUM_TLS_SECURITY_POLICY, result, status);
        return status;
    }
}