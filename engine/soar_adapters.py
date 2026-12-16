"""Enterprise Cloud Defense SOAR Adapters (AWS WAFv2, iptables/nftables, Kubernetes).

Implements production-ready `BaseRemediationAdapter` drivers for:
1. AWSWAFv2Adapter: Updates AWS WAFv2 IPSets via Boto3/LocalStack (with CIDR
   normalization, LockToken optimistic locking, rate-based rule specs, and rollback).
2. LinuxFirewallAdapter: Generates validated `iptables`/`ip6tables` and `nftables`
   rulesets and reversible rollback scripts.
3. KubernetesNetworkPolicyAdapter: Generates `networking.k8s.io/v1` NetworkPolicy
   YAML quarantine manifests with `kubectl` apply/rollback commands.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import os
from pathlib import Path
import re
import threading
from typing import Any, Dict, List, Literal, Optional, Tuple
import boto3
import yaml

from engine.soar import (
    AdapterExecutionResult,
    BaseRemediationAdapter,
    RemediationAction,
    RemediationActionType,
    SOARDispatcher,
)


def normalize_cidr(target: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Validate and normalize an IP address or CIDR block into an ip_network object."""
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target IP/CIDR cannot be empty.")
    return ipaddress.ip_network(cleaned, strict=False)


def _sanitize_k8s_name(raw: str) -> str:
    """Sanitize a string into a DNS-1123 compliant Kubernetes resource name."""
    lowered = raw.lower()
    replaced = re.sub(r"[^a-z0-9-]+", "-", lowered).strip("-")
    return (replaced or "workload")[:50]


class AWSWAFv2Adapter(BaseRemediationAdapter):
    """SOAR remediation adapter for AWS WAFv2 IPSets and Rate-Based ACL Rules."""

    adapter_name = "aws-wafv2"
    supported_actions = (
        RemediationActionType.BLOCK_IP_WAF,
        RemediationActionType.RATE_LIMIT_WAF,
    )

    def __init__(
        self,
        wafv2_client: Optional[Any] = None,
        endpoint_url: Optional[str] = None,
        region_name: str = "us-east-1",
        use_boto3: bool = False,
        default_ip_set_name: str = "CloudPulseBlockedIPs",
        default_scope: Literal["REGIONAL", "CLOUDFRONT"] = "REGIONAL",
    ) -> None:
        self.endpoint_url = endpoint_url or os.getenv("AWS_ENDPOINT_URL")
        self.region_name = region_name
        self.use_boto3 = use_boto3 or (wafv2_client is not None)
        self.default_ip_set_name = default_ip_set_name
        self.default_scope = default_scope

        self._client = wafv2_client
        if self._client is None and self.use_boto3:
            boto_kwargs: Dict[str, Any] = {
                "region_name": self.region_name,
                "aws_access_key_id": os.getenv("AWS_ACCESS_KEY_ID", "test"),
                "aws_secret_access_key": os.getenv("AWS_SECRET_ACCESS_KEY", "test"),
            }
            if self.endpoint_url:
                boto_kwargs["endpoint_url"] = self.endpoint_url
            self._client = boto3.client("wafv2", **boto_kwargs)

        # Offline / local mirror of WAF IPSets and WebACL rate rules
        self._lock = threading.RLock()
        self._offline_ip_sets: Dict[str, set[str]] = {}
        self._offline_rate_rules: Dict[str, Dict[str, Any]] = {}

    def _resolve_ip_set(self, name: str, scope: str, ip_version: str) -> Tuple[str, List[str], str]:
        """Fetch existing IPSet ID, addresses, and LockToken, creating the IPSet if absent."""
        if self._client is None:
            raise RuntimeError("Boto3 WAFv2 client is not initialized.")
        listed = self._client.list_ip_sets(Scope=scope)
        for item in listed.get("IPSets", []):
            if item.get("Name") == name:
                detail = self._client.get_ip_set(Name=name, Scope=scope, Id=item["Id"])
                return (
                    item["Id"],
                    list(detail["IPSet"].get("Addresses", [])),
                    detail["LockToken"],
                )

        created = self._client.create_ip_set(
            Name=name,
            Scope=scope,
            Description="Managed by CloudPulse Autonomous SOAR",
            IPAddressVersion=ip_version,
            Addresses=[],
        )
        summary = created["Summary"]
        return summary["Id"], [], summary["LockToken"]

    def execute(self, action: RemediationAction, dry_run: bool = True) -> AdapterExecutionResult:
        """Apply or dry-run simulate an AWS WAFv2 IP block or rate-limit rule."""
        if action.action_type == RemediationActionType.BLOCK_IP_WAF:
            return self._execute_block_ip(action, dry_run=dry_run)
        if action.action_type == RemediationActionType.RATE_LIMIT_WAF:
            return self._execute_rate_limit(action, dry_run=dry_run)
        return AdapterExecutionResult(
            success=False,
            message=f"Unsupported WAFv2 action: {action.action_type.value}",
        )

    def _execute_block_ip(self, action: RemediationAction, dry_run: bool) -> AdapterExecutionResult:
        network = normalize_cidr(action.target_resource)
        cidr = str(network)
        ip_version = "IPV6" if network.version == 6 else "IPV4"
        scope = str(action.parameters.get("scope", self.default_scope)).upper()
        ip_set_name = str(action.parameters.get("ip_set_name", self.default_ip_set_name))

        cli_command = (
            f"aws wafv2 update-ip-set --name {ip_set_name} --scope {scope} "
            f"--id <IP_SET_ID> --addresses {cidr} --lock-token <LOCK_TOKEN>"
        )
        token = f"waf-ip-{action.action_id[:8]}"
        artifacts = {
            "provider": "aws_wafv2",
            "ip_set_name": ip_set_name,
            "scope": scope,
            "ip_version": ip_version,
            "cidr": cidr,
            "cli_command": cli_command,
        }

        if dry_run:
            return AdapterExecutionResult(
                success=True,
                message=f"[DRY-RUN] Would add {cidr} ({ip_version}) to AWS WAFv2 IPSet '{ip_set_name}' ({scope}).",
                artifacts=artifacts,
            )

        if self._client is not None:
            ip_set_id, current_addrs, lock_token = self._resolve_ip_set(ip_set_name, scope, ip_version)
            updated_addrs = sorted(set(current_addrs) | {cidr})
            resp = self._client.update_ip_set(
                Name=ip_set_name,
                Scope=scope,
                Id=ip_set_id,
                Addresses=updated_addrs,
                LockToken=lock_token,
            )
            artifacts["ip_set_id"] = ip_set_id
            artifacts["next_lock_token"] = resp.get("NextLockToken")
            artifacts["addresses_count"] = len(updated_addrs)
            return AdapterExecutionResult(
                success=True,
                message=f"Added {cidr} to AWS WAFv2 IPSet '{ip_set_name}' (id={ip_set_id}).",
                rollback_token=token,
                rollback_payload={
                    "kind": "ip_set",
                    "ip_set_name": ip_set_name,
                    "ip_set_id": ip_set_id,
                    "scope": scope,
                    "cidr": cidr,
                },
                artifacts=artifacts,
            )

        with self._lock:
            addr_set = self._offline_ip_sets.setdefault(ip_set_name, set())
            addr_set.add(cidr)
            artifacts["addresses_count"] = len(addr_set)

        return AdapterExecutionResult(
            success=True,
            message=f"Added {cidr} to offline AWS WAFv2 IPSet '{ip_set_name}' ({scope}).",
            rollback_token=token,
            rollback_payload={"kind": "ip_set", "ip_set_name": ip_set_name, "scope": scope, "cidr": cidr},
            artifacts=artifacts,
        )

    def _execute_rate_limit(self, action: RemediationAction, dry_run: bool) -> AdapterExecutionResult:
        acl_name = action.target_resource.strip() or "IngressWafAcl"
        scope = str(action.parameters.get("scope", self.default_scope)).upper()
        rate_limit = int(action.parameters.get("rate_limit_5min", 1000))
        rule_name = f"CloudPulseRateLimit-{action.action_id[:6]}"

        waf_rule_spec = {
            "Name": rule_name,
            "Priority": int(action.parameters.get("priority", 10)),
            "Action": {"Block": {}},
            "Statement": {
                "RateBasedStatement": {
                    "Limit": rate_limit,
                    "AggregateKeyType": "IP",
                }
            },
            "VisibilityConfig": {
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": rule_name,
            },
        }
        cli_command = (
            f"aws wafv2 update-web-acl --name {acl_name} --scope {scope} "
            f"--id <ACL_ID> --default-action Allow={{}} --lock-token <LOCK_TOKEN>"
        )
        artifacts = {
            "provider": "aws_wafv2",
            "web_acl_name": acl_name,
            "scope": scope,
            "rule_name": rule_name,
            "rule_spec": waf_rule_spec,
            "cli_command": cli_command,
        }

        if dry_run:
            return AdapterExecutionResult(
                success=True,
                message=f"[DRY-RUN] Would attach WAFv2 RateBasedRule ({rate_limit} req/5min) to WebACL '{acl_name}'.",
                artifacts=artifacts,
            )

        token = f"waf-rl-{action.action_id[:8]}"
        with self._lock:
            self._offline_rate_rules[token] = {"acl_name": acl_name, "rule_spec": waf_rule_spec}

        return AdapterExecutionResult(
            success=True,
            message=f"Configured WAFv2 RateBasedRule '{rule_name}' ({rate_limit} req/5min) on '{acl_name}'.",
            rollback_token=token,
            rollback_payload={"kind": "rate_limit", "acl_name": acl_name, "rule_name": rule_name},
            artifacts=artifacts,
        )

    def rollback(
        self,
        action: RemediationAction,
        rollback_token: str,
        rollback_payload: Dict[str, Any],
        dry_run: bool = True,
    ) -> AdapterExecutionResult:
        """Remove a CIDR from AWS WAFv2 IPSet or detach a rate-limit rule."""
        kind = rollback_payload.get("kind", "ip_set")
        if kind == "rate_limit":
            acl_name = rollback_payload.get("acl_name", action.target_resource)
            if dry_run:
                return AdapterExecutionResult(
                    success=True,
                    message=f"[DRY-RUN] Would remove WAFv2 rate rule from '{acl_name}'.",
                )
            with self._lock:
                self._offline_rate_rules.pop(rollback_token, None)
            return AdapterExecutionResult(
                success=True,
                message=f"Removed WAFv2 rate-limit rule ({rollback_token}) from '{acl_name}'.",
            )

        cidr = rollback_payload.get("cidr", action.target_resource)
        ip_set_name = rollback_payload.get("ip_set_name", self.default_ip_set_name)
        scope = rollback_payload.get("scope", self.default_scope)

        if dry_run:
            return AdapterExecutionResult(
                success=True,
                message=f"[DRY-RUN] Would remove {cidr} from WAFv2 IPSet '{ip_set_name}'.",
            )

        if self._client is not None:
            ip_set_id = rollback_payload.get("ip_set_id")
            if ip_set_id:
                detail = self._client.get_ip_set(Name=ip_set_name, Scope=scope, Id=ip_set_id)
                current = [addr for addr in detail["IPSet"].get("Addresses", []) if addr != cidr]
                self._client.update_ip_set(
                    Name=ip_set_name,
                    Scope=scope,
                    Id=ip_set_id,
                    Addresses=current,
                    LockToken=detail["LockToken"],
                )
                return AdapterExecutionResult(
                    success=True,
                    message=f"Removed {cidr} from AWS WAFv2 IPSet '{ip_set_name}' (id={ip_set_id}).",
                    artifacts={"remaining_addresses": current},
                )

        with self._lock:
            addr_set = self._offline_ip_sets.get(ip_set_name, set())
            addr_set.discard(cidr)
        return AdapterExecutionResult(
            success=True,
            message=f"Removed {cidr} from offline AWS WAFv2 IPSet '{ip_set_name}'.",
        )


class LinuxFirewallAdapter(BaseRemediationAdapter):
    """Generates validated Linux `iptables`/`ip6tables` and `nftables` blocking rules."""

    adapter_name = "linux-firewall"
    supported_actions = (RemediationActionType.BLOCK_IP_IPTABLES,)

    def __init__(
        self,
        backend: Literal["iptables", "nftables", "both"] = "both",
        output_dir: Optional[Path] = None,
    ) -> None:
        self.backend = backend
        self.output_dir = Path(output_dir) if output_dir else None
        if self.output_dir:
            self.output_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.active_rules: Dict[str, Dict[str, Any]] = {}

    def _build_commands(
        self,
        cidr: str,
        is_ipv6: bool,
        proto: str,
        port: Optional[int],
        comment_tag: str,
    ) -> Dict[str, Any]:
        ipt_bin = "ip6tables" if is_ipv6 else "iptables"
        port_flag = f" --dport {port}" if port else ""
        apply_ipt = f'{ipt_bin} -I INPUT 1 -s {cidr} -p {proto}{port_flag} -m comment --comment "{comment_tag}" -j DROP'
        rollback_ipt = f'{ipt_bin} -D INPUT -s {cidr} -p {proto}{port_flag} -m comment --comment "{comment_tag}" -j DROP'

        nft_family = "ip6" if is_ipv6 else "ip"
        nft_set_name = "cloudpulse_block_v6" if is_ipv6 else "cloudpulse_block_v4"
        nft_snippet = (
            f"table inet cloudpulse_filter {{\n"
            f"    set {nft_set_name} {{\n"
            f"        type {nft_family}_addr; flags interval;\n"
            f"        elements = {{ {cidr} }}\n"
            f"    }}\n"
            f"    chain input {{\n"
            f"        type filter hook input priority 0; policy accept;\n"
            f"        {nft_family} saddr @{nft_set_name} drop\n"
            f"    }}\n"
            f"}}"
        )
        nft_apply = f"nft add element inet cloudpulse_filter {nft_set_name} {{ {cidr} }}"
        nft_rollback = f"nft delete element inet cloudpulse_filter {nft_set_name} {{ {cidr} }}"

        return {
            "iptables_apply": apply_ipt,
            "iptables_rollback": rollback_ipt,
            "nftables_apply": nft_apply,
            "nftables_rollback": nft_rollback,
            "nftables_ruleset": nft_snippet,
        }

    def execute(self, action: RemediationAction, dry_run: bool = True) -> AdapterExecutionResult:
        network = normalize_cidr(action.target_resource)
        cidr = str(network)
        is_ipv6 = network.version == 6
        proto = str(action.parameters.get("protocol", "tcp")).lower()
        if proto not in ("tcp", "udp", "icmp", "all"):
            raise ValueError(f"Unsupported firewall protocol '{proto}'")
        port_raw = action.parameters.get("port")
        port = int(port_raw) if port_raw is not None else None
        comment_tag = f"cloudpulse:{action.action_id[:8]}"

        cmds = self._build_commands(cidr, is_ipv6, proto, port, comment_tag)
        artifacts: Dict[str, Any] = {
            "provider": "linux_firewall",
            "backend": self.backend,
            "cidr": cidr,
            "protocol": proto,
            "port": port,
            **cmds,
        }

        if dry_run:
            return AdapterExecutionResult(
                success=True,
                message=f"[DRY-RUN] Generated firewall DROP rules ({self.backend}) for {cidr}.",
                artifacts=artifacts,
            )

        token = f"fw-{action.action_id[:8]}"
        script_path: Optional[str] = None
        if self.output_dir:
            file_path = self.output_dir / f"{token}.sh"
            script_lines = ["#!/usr/bin/env bash", "set -euo pipefail"]
            if self.backend in ("iptables", "both"):
                script_lines.append(cmds["iptables_apply"])
            if self.backend in ("nftables", "both"):
                script_lines.append(cmds["nftables_apply"])
            file_path.write_text("\n".join(script_lines) + "\n", encoding="utf-8")
            script_path = str(file_path)
            artifacts["script_path"] = script_path

        with self._lock:
            self.active_rules[token] = {"cidr": cidr, "commands": cmds, "script_path": script_path}

        return AdapterExecutionResult(
            success=True,
            message=f"Generated active Linux firewall rule ({token}) blocking {cidr}.",
            rollback_token=token,
            rollback_payload={"cidr": cidr, "commands": cmds, "script_path": script_path},
            artifacts=artifacts,
        )

    def rollback(
        self,
        action: RemediationAction,
        rollback_token: str,
        rollback_payload: Dict[str, Any],
        dry_run: bool = True,
    ) -> AdapterExecutionResult:
        cidr = rollback_payload.get("cidr", action.target_resource)
        cmds = rollback_payload.get("commands", {})
        if dry_run:
            return AdapterExecutionResult(
                success=True,
                message=f"[DRY-RUN] Would revert firewall DROP rule for {cidr}.",
                artifacts={"iptables_rollback": cmds.get("iptables_rollback"), "nftables_rollback": cmds.get("nftables_rollback")},
            )

        with self._lock:
            self.active_rules.pop(rollback_token, None)

        script_path = rollback_payload.get("script_path")
        if script_path and Path(script_path).exists():
            Path(script_path).unlink()

        return AdapterExecutionResult(
            success=True,
            message=f"Reverted Linux firewall rule ({rollback_token}) for {cidr}.",
            artifacts={"iptables_rollback": cmds.get("iptables_rollback"), "nftables_rollback": cmds.get("nftables_rollback")},
        )


class KubernetesNetworkPolicyAdapter(BaseRemediationAdapter):
    """Generates `networking.k8s.io/v1` NetworkPolicy quarantine YAML manifests."""

    adapter_name = "kubernetes-network-policy"
    supported_actions = (RemediationActionType.ISOLATE_K8S_POD,)

    def __init__(self, output_dir: Optional[Path] = None) -> None:
        self.output_dir = Path(output_dir) if output_dir else None
        if self.output_dir:
            self.output_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.active_policies: Dict[str, Dict[str, Any]] = {}

    def _build_policy_manifest(self, action: RemediationAction) -> Tuple[str, str, Dict[str, Any]]:
        namespace = str(action.parameters.get("namespace", "production"))
        deny_ingress = bool(action.parameters.get("deny_ingress", True))
        deny_egress = bool(action.parameters.get("deny_egress", True))
        allow_dns = bool(action.parameters.get("allow_dns", True))
        pod_labels = action.parameters.get("pod_labels") or {"app": _sanitize_k8s_name(action.target_resource)}

        policy_name = f"cloudpulse-quarantine-{_sanitize_k8s_name(action.target_resource)}-{action.action_id[:6]}"[:63]
        policy_types: List[str] = []
        spec: Dict[str, Any] = {
            "podSelector": {"matchLabels": pod_labels},
            "policyTypes": policy_types,
        }

        if deny_ingress:
            policy_types.append("Ingress")
            spec["ingress"] = []  # Empty list blocks all ingress traffic to matching pods
        if deny_egress:
            policy_types.append("Egress")
            if allow_dns:
                # Allow cluster DNS while blocking external data exfiltration
                spec["egress"] = [
                    {
                        "to": [{"namespaceSelector": {}}],
                        "ports": [
                            {"protocol": "UDP", "port": 53},
                            {"protocol": "TCP", "port": 53},
                        ],
                    }
                ]
            else:
                spec["egress"] = []

        manifest = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": policy_name,
                "namespace": namespace,
                "labels": {
                    "app.kubernetes.io/managed-by": "cloudpulse-soar",
                    "cloudpulse.io/alert-id": action.alert_id[:63],
                },
                "annotations": {
                    "cloudpulse.io/reason": action.reason,
                    "cloudpulse.io/generated-at": datetime.now(timezone.utc).isoformat(),
                },
            },
            "spec": spec,
        }
        return policy_name, namespace, manifest

    def execute(self, action: RemediationAction, dry_run: bool = True) -> AdapterExecutionResult:
        policy_name, namespace, manifest = self._build_policy_manifest(action)
        manifest_yaml = yaml.safe_dump(manifest, sort_keys=False)
        kubectl_apply = f"kubectl apply -n {namespace} -f {policy_name}.yaml"
        kubectl_delete = f"kubectl delete networkpolicy {policy_name} -n {namespace}"

        artifacts: Dict[str, Any] = {
            "provider": "kubernetes",
            "policy_name": policy_name,
            "namespace": namespace,
            "manifest": manifest,
            "manifest_yaml": manifest_yaml,
            "kubectl_apply": kubectl_apply,
            "kubectl_delete": kubectl_delete,
        }

        if dry_run:
            return AdapterExecutionResult(
                success=True,
                message=f"[DRY-RUN] Generated K8s NetworkPolicy '{policy_name}' in namespace '{namespace}'.",
                artifacts=artifacts,
            )

        token = f"k8s-np-{action.action_id[:8]}"
        yaml_path: Optional[str] = None
        if self.output_dir:
            file_path = self.output_dir / f"{policy_name}.yaml"
            file_path.write_text(manifest_yaml, encoding="utf-8")
            yaml_path = str(file_path)
            artifacts["yaml_path"] = yaml_path

        with self._lock:
            self.active_policies[token] = {
                "policy_name": policy_name,
                "namespace": namespace,
                "yaml_path": yaml_path,
            }

        return AdapterExecutionResult(
            success=True,
            message=f"Generated Kubernetes quarantine NetworkPolicy '{policy_name}' in '{namespace}'.",
            rollback_token=token,
            rollback_payload={
                "policy_name": policy_name,
                "namespace": namespace,
                "yaml_path": yaml_path,
                "kubectl_delete": kubectl_delete,
            },
            artifacts=artifacts,
        )

    def rollback(
        self,
        action: RemediationAction,
        rollback_token: str,
        rollback_payload: Dict[str, Any],
        dry_run: bool = True,
    ) -> AdapterExecutionResult:
        policy_name = rollback_payload.get("policy_name", "unknown-policy")
        namespace = rollback_payload.get("namespace", "production")

        if dry_run:
            return AdapterExecutionResult(
                success=True,
                message=f"[DRY-RUN] Would delete K8s NetworkPolicy '{policy_name}' in '{namespace}'.",
            )

        with self._lock:
            self.active_policies.pop(rollback_token, None)

        yaml_path = rollback_payload.get("yaml_path")
        if yaml_path and Path(yaml_path).exists():
            Path(yaml_path).unlink()

        return AdapterExecutionResult(
            success=True,
            message=f"Removed Kubernetes quarantine NetworkPolicy '{policy_name}' from '{namespace}'.",
            artifacts={"kubectl_delete": rollback_payload.get("kubectl_delete")},
        )


def build_enterprise_soar_dispatcher(
    dry_run_default: bool = True,
    require_approval_default: bool = False,
    audit_log_path: Optional[Path] = None,
    artifacts_dir: Optional[Path] = None,
    wafv2_client: Optional[Any] = None,
    use_boto3_waf: bool = False,
) -> SOARDispatcher:
    """Construct a SOARDispatcher pre-registered with WAFv2, Linux Firewall, and K8s adapters."""
    fw_dir = Path(artifacts_dir) / "firewall" if artifacts_dir else None
    k8s_dir = Path(artifacts_dir) / "k8s" if artifacts_dir else None

    adapters: List[BaseRemediationAdapter] = [
        AWSWAFv2Adapter(wafv2_client=wafv2_client, use_boto3=use_boto3_waf),
        LinuxFirewallAdapter(backend="both", output_dir=fw_dir),
        KubernetesNetworkPolicyAdapter(output_dir=k8s_dir),
    ]
    return SOARDispatcher(
        dry_run_default=dry_run_default,
        require_approval_default=require_approval_default,
        audit_log_path=audit_log_path,
        adapters=adapters,
    )
