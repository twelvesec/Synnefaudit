package com.twelvesec.synnefaudit.AWS.Checks;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.twelvesec.synnefaudit.AWS.AWSFinding;
import com.twelvesec.synnefaudit.CloudCheck;
import com.twelvesec.synnefaudit.DataWriter;
import com.twelvesec.synnefaudit.SharedDataProvider;
import com.twelvesec.synnefaudit.messages.Text;
import software.amazon.awssdk.services.elasticloadbalancing.ElasticLoadBalancingAsyncClient;
import software.amazon.awssdk.services.elasticloadbalancing.model.*;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

public class ClassicELBCheck implements CloudCheck {
    private List<LoadBalancerDescription> allClassicBalancers;
    private final DataWriter writer;
    private final SharedDataProvider sharedDataProvider;
    private final ElasticLoadBalancingAsyncClient elb;
    private final JsonNode config;

    private final Map<String, String> TLS_1_2_OR_HIGHER_POLICIES;

    public ClassicELBCheck(DataWriter writer, SharedDataProvider sharedDataProvider,
                           ElasticLoadBalancingAsyncClient elb, JsonNode config) {
        this.writer = writer;
        this.sharedDataProvider = sharedDataProvider;
        this.elb = elb;
        this.config = config;

        TLS_1_2_OR_HIGHER_POLICIES = getStringMap(config.path("tls_1_2_or_higher_policies"));
    }

    @Override
    public CompletableFuture<Void> runAllChecksAsync() {
        CompletableFuture<List<LoadBalancerDescription>> loadBalancers = sharedDataProvider.getAllClassicLoadBalancers()
                .exceptionally(ex -> null);

        return loadBalancers.thenCompose(lb -> {
            this.allClassicBalancers = lb != null ? lb : Collections.emptyList();

            List<Supplier<CheckResult>> checksList = List.of(
                    wrapCheck(this::checkClassicELBConnectionDrainingEnabled,      AWSFinding.ELB_CLASSIC_CONNECTION_DRAINING_ENABLED, this::reportError),
                    wrapCheck(this::checkClassicELBCrossZoneLoadBalancingEnabled,  AWSFinding.ELB_CLASSIC_CROSS_ZONE_LOAD_BALANCING_ENABLED, this::reportError),
                    wrapCheck(this::checkClassicELBDesyncMitigationMode,           AWSFinding.ELB_CLASSIC_DESYNC_MITIGATION_MODE, this::reportError),
                    wrapCheck(this::checkClassicELBHttpsListenersTLS12,            AWSFinding.ELB_CLASSIC_HTTPS_LISTENER_TLS_1_2, this::reportError),
                    wrapCheck(this::checkClassicELBNotInternetFacing,              AWSFinding.ELB_CLASSIC_NOT_INTERNET_FACING, this::reportError),
                    wrapCheck(this::checkClassicELBMultipleAZ,                     AWSFinding.ELB_CLASSIC_MULTIPLE_AZ_CONFIGURED, this::reportError),
                    wrapCheck(this::checkClassicELBAccessLogsS3Enabled,            AWSFinding.ELB_CLASSIC_ACCESS_LOGS_S3_ENABLED, this::reportError),
                    wrapCheck(this::checkClassicELBOnlyHttpsOrSslListeners,        AWSFinding.ELB_CLASSIC_ONLY_HTTPS_OR_SSL_LISTENERS, this::reportError),
                    wrapCheck(this::checkClassicELBListenersUseAcmCertificates,    AWSFinding.ELB_CLASSIC_LISTENERS_USE_ACM_CERTIFICATES, this::reportError)
            );
            return runChecksInList(checksList, writer);
        });
    }

    @Override
    public void reportError(CloudCheck.ErrorReport report) {
        writer.addToBuffer(report.finding(), report.message(), report.status());
    }

    private Status checkClassicELBConnectionDrainingEnabled() {
        if (allClassicBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELB_CLASSIC_CONNECTION_DRAINING_ENABLED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allClassicBalancers.stream()
                .map(lb -> {
                    String name = lb.loadBalancerName();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeLoadBalancerAttributesResponse response = elb.describeLoadBalancerAttributes(
                                DescribeLoadBalancerAttributesRequest.builder().loadBalancerName(name).build()
                        ).join();

                        boolean enabled = response.loadBalancerAttributes().connectionDraining() != null
                                && response.loadBalancerAttributes().connectionDraining().enabled();

                        s = enabled ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(response.loadBalancerAttributes().connectionDraining());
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
        writer.addToBuffer(AWSFinding.ELB_CLASSIC_CONNECTION_DRAINING_ENABLED, result, status);
        return status;
    }

    private Status checkClassicELBCrossZoneLoadBalancingEnabled() {
        if (allClassicBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELB_CLASSIC_CROSS_ZONE_LOAD_BALANCING_ENABLED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allClassicBalancers.stream()
                .map(lb -> {
                    String name = lb.loadBalancerName();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeLoadBalancerAttributesResponse response = elb.describeLoadBalancerAttributes(
                                DescribeLoadBalancerAttributesRequest.builder().loadBalancerName(name).build()
                        ).join();

                        boolean enabled = response.loadBalancerAttributes().crossZoneLoadBalancing() != null
                                && response.loadBalancerAttributes().crossZoneLoadBalancing().enabled();

                        s = enabled ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(response.loadBalancerAttributes());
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
        writer.addToBuffer(AWSFinding.ELB_CLASSIC_CROSS_ZONE_LOAD_BALANCING_ENABLED, result, status);
        return status;
    }

    private Status checkClassicELBDesyncMitigationMode() {
        if (allClassicBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELB_CLASSIC_DESYNC_MITIGATION_MODE,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allClassicBalancers.stream()
                .map(lb -> {
                    String name = lb.loadBalancerName();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeLoadBalancerAttributesResponse response = elb.describeLoadBalancerAttributes(
                                DescribeLoadBalancerAttributesRequest.builder().loadBalancerName(name).build()
                        ).join();

                        String mode = response.loadBalancerAttributes().additionalAttributes().stream()
                                .filter(attr -> "routing.http.desync_mitigation_mode".equals(attr.key()))
                                .map(AdditionalAttribute::value)
                                .findFirst()
                                .orElse("defensive");

                        boolean isSecure = "defensive".equalsIgnoreCase(mode) || "strictest".equalsIgnoreCase(mode);
                        s = isSecure ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(response.loadBalancerAttributes().additionalAttributes());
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
        writer.addToBuffer(AWSFinding.ELB_CLASSIC_DESYNC_MITIGATION_MODE, result, status);
        return status;
    }

    private Status checkClassicELBHttpsListenersTLS12() {
        if (allClassicBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELB_CLASSIC_HTTPS_LISTENER_TLS_1_2,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allClassicBalancers.stream()
                .map(lb -> {
                    String name = lb.loadBalancerName();
                    Status s;
                    ObjectNode r;
                    try {
                        boolean violation = lb.listenerDescriptions().stream()
                                .filter(ld -> "HTTPS".equalsIgnoreCase(ld.listener().protocol()) || "SSL".equalsIgnoreCase(ld.listener().protocol()))
                                .anyMatch(ld -> ld.policyNames().stream().noneMatch(this::isTls12OrHigherPolicy));

                        s = violation ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(lb.listenerDescriptions());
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
        writer.addToBuffer(AWSFinding.ELB_CLASSIC_HTTPS_LISTENER_TLS_1_2, result, status);
        return status;
    }

    private boolean isTls12OrHigherPolicy(String sslPolicy) {
        if (sslPolicy == null || sslPolicy.isEmpty() || TLS_1_2_OR_HIGHER_POLICIES == null) {
            return false;
        }
        return TLS_1_2_OR_HIGHER_POLICIES.values().stream()
                .anyMatch(policies -> policies != null && policies.contains(sslPolicy));
    }

    private Status checkClassicELBNotInternetFacing() {
        if (allClassicBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELB_CLASSIC_NOT_INTERNET_FACING,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allClassicBalancers.stream()
                .map(lb -> {
                    String name = lb.loadBalancerName();
                    Status s;
                    ObjectNode r;
                    try {
                        String scheme = lb.scheme();
                        s = "internet-facing".equalsIgnoreCase(scheme) ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(lb);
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
        writer.addToBuffer(AWSFinding.ELB_CLASSIC_NOT_INTERNET_FACING, result, status);
        return status;
    }

    private Status checkClassicELBMultipleAZ() {
        if (allClassicBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELB_CLASSIC_MULTIPLE_AZ_CONFIGURED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allClassicBalancers.stream()
                .map(lb -> {
                    String name = lb.loadBalancerName();
                    Status s;
                    ObjectNode r;
                    try {
                        boolean multiAz = lb.availabilityZones() != null && lb.availabilityZones().size() > 1;
                        s = multiAz ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(lb);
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
        writer.addToBuffer(AWSFinding.ELB_CLASSIC_MULTIPLE_AZ_CONFIGURED, result, status);
        return status;
    }

    private Status checkClassicELBAccessLogsS3Enabled() {
        if (allClassicBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELB_CLASSIC_ACCESS_LOGS_S3_ENABLED,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allClassicBalancers.stream()
                .map(lb -> {
                    String name = lb.loadBalancerName();
                    Status s;
                    ObjectNode r;
                    try {
                        DescribeLoadBalancerAttributesResponse response = elb.describeLoadBalancerAttributes(
                                DescribeLoadBalancerAttributesRequest.builder().loadBalancerName(name).build()
                        ).join();

                        boolean enabled = response.loadBalancerAttributes().accessLog() != null
                                && response.loadBalancerAttributes().accessLog().enabled();

                        s = enabled ? Status.PASS : Status.FAIL;
                        r = MAPPER.valueToTree(response.loadBalancerAttributes());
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
        writer.addToBuffer(AWSFinding.ELB_CLASSIC_ACCESS_LOGS_S3_ENABLED, result, status);
        return status;
    }

    private Status checkClassicELBOnlyHttpsOrSslListeners() {
        if (allClassicBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELB_CLASSIC_ONLY_HTTPS_OR_SSL_LISTENERS,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allClassicBalancers.stream()
                .map(lb -> {
                    String name = lb.loadBalancerName();
                    Status s;
                    ObjectNode r;
                    try {
                        List<ListenerDescription> listeners = lb.listenerDescriptions();
                        if (listeners == null || listeners.isEmpty()) {
                            s = Status.FAIL;
                        } else {
                            boolean allSecure = listeners.stream().allMatch(ld -> {
                                String proto = ld.listener().protocol();
                                return "HTTPS".equalsIgnoreCase(proto) || "SSL".equalsIgnoreCase(proto);
                            });
                            s = allSecure ? Status.PASS : Status.FAIL;
                        }
                        r = MAPPER.valueToTree(listeners);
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
        writer.addToBuffer(AWSFinding.ELB_CLASSIC_ONLY_HTTPS_OR_SSL_LISTENERS, result, status);
        return status;
    }

    private Status checkClassicELBListenersUseAcmCertificates() {
        if (allClassicBalancers.isEmpty()) {
            writer.addToBuffer(AWSFinding.ELB_CLASSIC_LISTENERS_USE_ACM_CERTIFICATES,
                    Text.NO_ELBS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allClassicBalancers.stream()
                .map(lb -> {
                    String name = lb.loadBalancerName();
                    Status s;
                    ObjectNode r;
                    try {
                        List<ListenerDescription> listeners = lb.listenerDescriptions();
                        boolean violation = listeners.stream()
                                .map(ListenerDescription::listener)
                                .filter(l -> "HTTPS".equalsIgnoreCase(l.protocol()) || "SSL".equalsIgnoreCase(l.protocol()))
                                .anyMatch(l -> l.sslCertificateId() == null || !l.sslCertificateId().contains(":acm:"));

                        s = violation ? Status.FAIL : Status.PASS;
                        r = MAPPER.valueToTree(listeners);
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
        writer.addToBuffer(AWSFinding.ELB_CLASSIC_LISTENERS_USE_ACM_CERTIFICATES, result, status);
        return status;
    }
}