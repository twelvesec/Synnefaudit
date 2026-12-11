package com.twelvesec.synnefaudit.AWS.Checks;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.twelvesec.synnefaudit.AWS.AWSFinding;
import com.twelvesec.synnefaudit.CloudCheck;
import com.twelvesec.synnefaudit.DataWriter;
import com.twelvesec.synnefaudit.PaginatorHelper;
import com.twelvesec.synnefaudit.SharedDataProvider;
import com.twelvesec.synnefaudit.messages.Text;
import software.amazon.awssdk.services.ec2.Ec2AsyncClient;
import software.amazon.awssdk.services.ec2.model.*;
import software.amazon.awssdk.services.ec2.model.VpcEndpoint;
import software.amazon.awssdk.services.iam.IamAsyncClient;
import software.amazon.awssdk.services.iam.model.GetPolicyRequest;
import software.amazon.awssdk.services.iam.model.GetPolicyResponse;
import software.amazon.awssdk.services.iam.model.GetPolicyVersionRequest;
import software.amazon.awssdk.services.iam.model.GetPolicyVersionResponse;
import software.amazon.awssdk.services.networkfirewall.NetworkFirewallAsyncClient;
import software.amazon.awssdk.services.networkfirewall.model.*;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class VPCsCheck implements CloudCheck {
    private List<Vpc> allVPCs;
    private List<VpcEndpoint> allVPCEndpoints;
    private List<Subnet> allVPCSubnets;
    private Map<String, List<Subnet>> subnetsByVpc;
    private List<RouteTable> allRouteTables;
    private final DataWriter writer;
    private final SharedDataProvider sharedDataProvider;
    private final Ec2AsyncClient ec2;
    private final NetworkFirewallAsyncClient networkFirewall;
    private final IamAsyncClient iam;

    public VPCsCheck(DataWriter writer, SharedDataProvider sharedDataProvider, 
                    Ec2AsyncClient ec2, NetworkFirewallAsyncClient networkFirewall, IamAsyncClient iam) {
        this.writer = writer;
        this.sharedDataProvider = sharedDataProvider;
        this.ec2 = ec2;
        this.networkFirewall = networkFirewall;
        this.iam = iam;
    }

    @Override
    public CompletableFuture<Void> runAllChecksAsync() {
        CompletableFuture<List<Vpc>> vpcs = sharedDataProvider.getAllVPCs()
                .exceptionally(ex -> null);
        CompletableFuture<List<VpcEndpoint>> vpcEndpoints = sharedDataProvider.getAllVPCEndpoints()
                .exceptionally(ex -> null);
        CompletableFuture<List<Subnet>> vpcSubnets = sharedDataProvider.getAllVPCSubnets()
                .exceptionally(ex -> null);
        CompletableFuture<List<RouteTable>> routeTables = sharedDataProvider.getAllRouteTables()
                .exceptionally(ex -> null);

        return CompletableFuture.allOf(vpcs, vpcEndpoints, vpcSubnets, routeTables)
                .thenCompose(v -> {
                    this.allVPCs = vpcs.join();
                    this.allVPCEndpoints = vpcEndpoints.join();
                    this.allVPCSubnets = vpcSubnets.join();
                    this.subnetsByVpc = this.allVPCSubnets.stream()
                            .collect(Collectors.groupingBy(Subnet::vpcId));
                    this.allRouteTables = routeTables.join();

                    List<Supplier<CheckResult>> checksList = List.of(
                            wrapCheck(this::VPCFirewallDisabled,            AWSFinding.VPC_FIREWALL_DISABLED, this::reportError),
                            wrapCheck(this::VPCFlowLoggingDisabled,         AWSFinding.VPC_FLOW_LOGGING_DISABLED, this::reportError),
                            wrapCheck(this::VPCSubnetsAssignPublicIP,       AWSFinding.VPC_SUBNETS_PUBLIC_IP_ON_LAUNCH, this::reportError),
                            wrapCheck(this::VPCEndpointsAllowFullAccess,    AWSFinding.VPC_ENDPOINTS_ALLOW_FULL_ACCESS, this::reportError),
                            wrapCheck(this::checkVpcsWithOnlyPublicSubnets, AWSFinding.VPCS_WITH_ONLY_PUBLIC_SUBNETS, this::reportError)
                    );
                    return runChecksInList(checksList, writer);
                });
    }

    @Override
    public void reportError(CloudCheck.ErrorReport report) {
        writer.addToBuffer(report.finding(), report.message(), report.status());
    }

    private Status VPCFirewallDisabled() {
        if (allVPCs.isEmpty()) {
            writer.addToBuffer(AWSFinding.VPC_FIREWALL_DISABLED, 
                            Text.NO_VPCS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allVPCs.stream()
            .map(vpc -> {
                String vpcId = vpc.vpcId(); 
                List<FirewallMetadata> allFirewalls = PaginatorHelper.collectPaginatedItems(
                    networkFirewall.listFirewallsPaginator(ListFirewallsRequest.builder().build()),
                    ListFirewallsResponse::firewalls
                ).join();
                
                List<String> matching = allFirewalls.stream()
                    .map(FirewallMetadata::firewallArn)
                    .filter(s -> {
                        Firewall fw = networkFirewall.describeFirewall(
                            DescribeFirewallRequest.builder().firewallArn(s).build()
                        ).join().firewall();
                        return vpcId.equals(fw.vpcId());
                    })
                    .toList();

                Map<String,Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), matching.isEmpty() ? Status.FAIL : Status.PASS);
                inner.put(Text.RESULT.toString(), matching.isEmpty() ? Text.NO_FIREWALLS_ASSOCIATED_WITH_VPC.toString() : String.join(", ", matching));
                return Map.<String,Object>of(vpcId, inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.VPC_FIREWALL_DISABLED, result, status);
        return status;
    }

    private Status VPCFlowLoggingDisabled() {
        if (allVPCs.isEmpty()) {
            writer.addToBuffer(AWSFinding.VPC_FLOW_LOGGING_DISABLED, 
                            Text.NO_VPCS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String,Object>> result = allVPCs.stream()
            .map(vpc -> {
                String vpcId = vpc.vpcId();
                List<FlowLog> flowLogs = PaginatorHelper.collectPaginatedItems(
                    ec2.describeFlowLogsPaginator(
                        DescribeFlowLogsRequest.builder()
                            .filter(Filter.builder().name("resource-id").values(vpcId).build()).build()
                    ),
                    DescribeFlowLogsResponse::flowLogs
                ).join();
                
                List<Map<String,Object>> serializedLogs = flowLogs.stream()
                    .<Map<String,Object>>map(log -> Map.of(
                        "flowLogId", log.flowLogId(),
                        "resourceId", log.resourceId(),
                        "trafficType", log.trafficTypeAsString(),
                        "logGroupName", log.logGroupName(),
                        "flowLogStatus", log.flowLogStatus(),
                        "creationTime", log.creationTime()
                    ))
                    .toList();

                Map<String,Object> inner = new HashMap<>();
                Status s = serializedLogs.isEmpty() ? Status.FAIL : Status.PASS;
                Object r = serializedLogs.isEmpty()
                    ? Text.FLOW_LOGGING_DISABLED_FOR_VPC.toString()
                    : serializedLogs;

                inner.put(Text.STATUS.toString(), s);
                inner.put(Text.RESULT.toString(), r);
                return Map.<String,Object>of(vpcId, inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.VPC_FLOW_LOGGING_DISABLED, result, status);
        return status;
    }

    private Status VPCSubnetsAssignPublicIP() {
        if (allVPCSubnets.isEmpty()) {
            writer.addToBuffer(AWSFinding.VPC_SUBNETS_PUBLIC_IP_ON_LAUNCH, 
                            Text.NO_VPC_SUBNETS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        List<Map<String, Object>> result = allVPCSubnets.stream()
            .map(sub -> {
                boolean violation = sub.mapPublicIpOnLaunch();
                ObjectNode r = MAPPER.valueToTree(sub.toBuilder());
                Map<String, Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), violation ? Status.FAIL : Status.PASS);
                inner.put(Text.RESULT.toString(), r);
                return Map.<String, Object>of(sub.subnetId(), inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.VPC_SUBNETS_PUBLIC_IP_ON_LAUNCH, result, status);
        return status;
    }

    private Status VPCEndpointsAllowFullAccess() {
        if (allVPCEndpoints.isEmpty()) {
            writer.addToBuffer(AWSFinding.VPC_ENDPOINTS_ALLOW_FULL_ACCESS, 
                            Text.NO_VPC_ENDPOINTS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        final String fullAccessArn = Text.POLICY_AMAZON_VPC_ENDPOINT_FULL_ACCESS.toString();
        
        GetPolicyResponse policyResp = iam.getPolicy(
            GetPolicyRequest.builder().policyArn(fullAccessArn).build()
        ).join();
        String versionId = policyResp.policy().defaultVersionId();
        GetPolicyVersionResponse versionResp = iam.getPolicyVersion(
            GetPolicyVersionRequest.builder().policyArn(fullAccessArn).versionId(versionId).build()
        ).join();
        String managedDocJson = URLDecoder.decode(
            versionResp.policyVersion().document(),
            StandardCharsets.UTF_8
        );

        String targetCanonical;
        try {
            JsonNode targetNode = MAPPER.readTree(managedDocJson);
            targetCanonical = MAPPER.writeValueAsString(targetNode);
        } catch (Exception e) {
            writer.addToBuffer(AWSFinding.VPC_ENDPOINTS_ALLOW_FULL_ACCESS, 
                            Text.EXCEPTION.toString().concat(e.getMessage()), Status.FAIL_EXCEPTION);
            return Status.FAIL_EXCEPTION;
        }

        List<Map<String,Object>> result = allVPCEndpoints.stream()
            .map(ep -> {
                Status s;
                ObjectNode r;
                try {
                    JsonNode policyNode = MAPPER.readTree(ep.policyDocument());
                    String actualCanonical = MAPPER.writeValueAsString(policyNode);
                    s = actualCanonical.equals(targetCanonical) ? Status.FAIL : Status.PASS;
                    r = MAPPER.valueToTree(policyNode);
                } catch (IOException e) {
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
                return Map.<String,Object>of(ep.vpcEndpointId(), inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer( AWSFinding.VPC_ENDPOINTS_ALLOW_FULL_ACCESS, result, status);
        return status;
    }

    private Status checkVpcsWithOnlyPublicSubnets() {
        if (allVPCs.isEmpty()) {
            writer.addToBuffer(AWSFinding.VPCS_WITH_ONLY_PUBLIC_SUBNETS, 
                            Text.NO_VPCS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        Set<String> publicSubnetIds = allRouteTables.stream()
            .flatMap(rt -> {
                boolean hasIGW = rt.routes().stream()
                    .anyMatch(route -> route.gatewayId() != null && route.gatewayId().startsWith("igw-"));
                if (!hasIGW) return Stream.empty();

                return rt.associations().stream()
                    .map(RouteTableAssociation::subnetId)
                    .filter(Objects::nonNull);
            })
            .collect(Collectors.toSet());

        List<Map<String, Object>> result = allVPCs.stream()
            .map(vpc -> {
                String vpcId = vpc.vpcId();
                List<Subnet> subnets = subnetsByVpc.getOrDefault(vpcId, List.of());
                boolean allPublic = !subnets.isEmpty() && subnets.stream()
                    .allMatch(subnet -> publicSubnetIds.contains(subnet.subnetId()));

                Status s = allPublic ? Status.FAIL : Status.PASS;

                ArrayNode subnetArray = MAPPER.createArrayNode();
                subnets.forEach(subnet ->
                    subnetArray.add(MAPPER.valueToTree(subnet.toBuilder()))
                );

                Map<String, Object> inner = new HashMap<>();
                inner.put(Text.STATUS.toString(), s);
                inner.put(Text.RESULT.toString(), subnetArray);

                return Map.<String, Object>of(vpcId, inner);
            })
            .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(AWSFinding.VPCS_WITH_ONLY_PUBLIC_SUBNETS, result, status);
        return status;
    }
}
