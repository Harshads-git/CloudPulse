"""MITRE ATT&CK Enterprise Matrix Mapping & Threat Intelligence Engine.

Correlates CloudPulse anomaly hypotheses, SHAP TreeExplainer feature attributions,
and temporal window telemetry metrics to formal MITRE ATT&CK Tactics and Techniques:
- TA0043 Reconnaissance (T1595.002 Active Scanning)
- TA0001 Initial Access (T1078.004 Cloud Accounts)
- TA0006 Credential Access (T1110.003 Password Spraying, T1110.004 Credential Stuffing)
- TA0007 Discovery (T1580 Cloud Infrastructure Discovery)
- TA0009 Collection (T1530 Data from Cloud Storage)
- TA0010 Exfiltration (T1048 Exfiltration Over Alternative Protocol)
- TA0040 Impact (T1498 Network DoS, T1499 Endpoint DoS)

Also exports ATT&CK Navigator v4.5 JSON heatmap layers for enterprise SOC workflows.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple
from pydantic import BaseModel, Field

from api.schemas import FeatureAttribution, ThreatAlert, WindowAggregate


TACTIC_ORDER: List[Tuple[str, str]] = [
    ("TA0043", "Reconnaissance"),
    ("TA0001", "Initial Access"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0009", "Collection"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]


class MITRETechnique(BaseModel):
    """Canonical MITRE ATT&CK Enterprise Technique specification."""

    technique_id: str
    name: str
    tactic_id: str
    tactic_name: str
    description: str
    cloud_platforms: List[str] = Field(default_factory=lambda: ["IaaS", "SaaS", "Containers", "Network"])
    data_sources: List[str] = Field(default_factory=list)
    mitigations: List[str] = Field(default_factory=list)
    reference_url: str = ""

    def model_post_init(self, __context: Any) -> None:
        if not self.reference_url:
            slug = self.technique_id.replace(".", "/")
            self.reference_url = f"https://attack.mitre.org/techniques/{slug}/"


class MITREMappingMatch(BaseModel):
    """Scored MITRE ATT&CK technique match corroborated by SHAP & telemetry signals."""

    technique: MITRETechnique
    confidence: float = Field(..., ge=0.0, le=1.0)
    matched_signals: List[str] = Field(default_factory=list)
    is_primary: bool = False


class MITREAssessment(BaseModel):
    """Complete MITRE ATT&CK mapping summary for a single threat alert or window."""

    alert_id: Optional[str] = None
    threat_hypothesis: str
    primary_technique: MITREMappingMatch
    secondary_techniques: List[MITREMappingMatch] = Field(default_factory=list)
    tactics_involved: List[str] = Field(default_factory=list)

    @property
    def all_technique_ids(self) -> List[str]:
        """Return ordered unique list of matched MITRE technique IDs."""
        ids = [self.primary_technique.technique.technique_id]
        for sec in self.secondary_techniques:
            tid = sec.technique.technique_id
            if tid not in ids:
                ids.append(tid)
        return ids


MITRE_TECHNIQUE_CATALOG: Dict[str, MITRETechnique] = {
    "T1498": MITRETechnique(
        technique_id="T1498",
        name="Network Denial of Service",
        tactic_id="TA0040",
        tactic_name="Impact",
        description="Adversaries flood cloud ingress endpoints across high-cardinality botnet IPs to degrade network availability.",
        cloud_platforms=["IaaS", "Network", "Containers"],
        data_sources=["Network Traffic: Network Traffic Flow", "Application Log: Application Log Content"],
        mitigations=["M1037: Filter Network Traffic", "M1031: Network Intrusion Prevention"],
    ),
    "T1499": MITRETechnique(
        technique_id="T1499",
        name="Endpoint Denial of Service",
        tactic_id="TA0040",
        tactic_name="Impact",
        description="Service exhaustion causing severe P95 latency spikes and backend HTTP 5xx resource saturation.",
        cloud_platforms=["IaaS", "SaaS", "Containers"],
        data_sources=["Application Log: Application Log Content", "Sensor Health: Host Status"],
        mitigations=["M1037: Filter Network Traffic"],
    ),
    "T1110.004": MITRETechnique(
        technique_id="T1110.004",
        name="Brute Force: Credential Stuffing",
        tactic_id="TA0006",
        tactic_name="Credential Access",
        description="Automated replay of breached username/password pairs triggering high 401/403 authentication failure bursts.",
        cloud_platforms=["SaaS", "IaaS", "Identity Provider"],
        data_sources=["Application Log: Application Log Content", "User Account: User Account Authentication"],
        mitigations=["M1036: Account Use Policies", "M1032: Multi-factor Authentication"],
    ),
    "T1110.003": MITRETechnique(
        technique_id="T1110.003",
        name="Brute Force: Password Spraying",
        tactic_id="TA0006",
        tactic_name="Credential Access",
        description="Testing common passwords across high unique user identities to evade per-account lockout thresholds.",
        cloud_platforms=["SaaS", "IaaS", "Identity Provider"],
        data_sources=["User Account: User Account Authentication", "Logon Session: Logon Session Creation"],
        mitigations=["M1036: Account Use Policies", "M1032: Multi-factor Authentication"],
    ),
    "T1078.004": MITRETechnique(
        technique_id="T1078.004",
        name="Valid Accounts: Cloud Accounts",
        tactic_id="TA0001",
        tactic_name="Initial Access",
        description="Misuse of valid IAM principals or STS tokens exhibiting anomalous off-hour or privileged access patterns.",
        cloud_platforms=["IaaS", "SaaS"],
        data_sources=["Logon Session: Logon Session Creation", "Application Log: Application Log Content"],
        mitigations=["M1026: Privileged Account Management", "M1032: Multi-factor Authentication"],
    ),
    "T1595.002": MITRETechnique(
        technique_id="T1595.002",
        name="Active Scanning: Vulnerability Scanning",
        tactic_id="TA0043",
        tactic_name="Reconnaissance",
        description="Automated probing of administrative/hidden HTTP endpoints generating elevated 4xx client error ratios.",
        cloud_platforms=["PRE", "IaaS", "Network"],
        data_sources=["Network Traffic: Network Traffic Flow", "Application Log: Application Log Content"],
        mitigations=["M1056: Pre-compromise"],
    ),
    "T1580": MITRETechnique(
        technique_id="T1580",
        name="Cloud Infrastructure Discovery",
        tactic_id="TA0007",
        tactic_name="Discovery",
        description="Unusual enumeration of cloud compute, IAM, and storage resources during anomalous hours.",
        cloud_platforms=["IaaS"],
        data_sources=["Cloud Service: Cloud Service Enumeration", "Instance: Instance Enumeration"],
        mitigations=["M1018: User Account Management"],
    ),
    "T1530": MITRETechnique(
        technique_id="T1530",
        name="Data from Cloud Storage",
        tactic_id="TA0009",
        tactic_name="Collection",
        description="Bulk retrieval of sensitive objects from S3/object stores indicated by abnormal response payload size.",
        cloud_platforms=["IaaS", "SaaS"],
        data_sources=["Cloud Storage: Cloud Storage Access", "Application Log: Application Log Content"],
        mitigations=["M1047: Audit", "M1022: Restrict File and Directory Permissions"],
    ),
    "T1048": MITRETechnique(
        technique_id="T1048",
        name="Exfiltration Over Alternative Protocol",
        tactic_id="TA0010",
        tactic_name="Exfiltration",
        description="Sustained outbound data egress surges transferring megabytes of payload over asymmetric sessions.",
        cloud_platforms=["IaaS", "Containers", "Network"],
        data_sources=["Network Traffic: Network Traffic Flow", "Network Traffic: Network Traffic Content"],
        mitigations=["M1031: Network Intrusion Prevention", "M1037: Filter Network Traffic"],
    ),
}


class MITREAttackMapper:
    """Maps CloudPulse ThreatAlerts, SHAP attributions, and windows to MITRE ATT&CK."""

    def __init__(self, catalog: Optional[Dict[str, MITRETechnique]] = None) -> None:
        self.catalog = catalog or MITRE_TECHNIQUE_CATALOG

    def map_alert(self, alert: ThreatAlert) -> MITREAssessment:
        """Produce a scored MITRE ATT&CK assessment for a ThreatAlert."""
        return self.map_window_and_attributions(
            threat_hypothesis=alert.threat_hypothesis,
            window=alert.raw_window_metrics,
            attributions=alert.top_contributions,
            alert_id=alert.alert_id,
        )

    def map_window_and_attributions(
        self,
        threat_hypothesis: str,
        window: WindowAggregate,
        attributions: Sequence[FeatureAttribution],
        alert_id: Optional[str] = None,
    ) -> MITREAssessment:
        """Evaluate all catalog techniques against hypothesis, SHAP values, and window telemetry."""
        shap_by_feature = {a.feature_name: a for a in attributions}
        hyp_lower = threat_hypothesis.lower()
        candidates: List[Tuple[float, MITRETechnique, List[str]]] = []

        # 1. T1498 - Network DoS
        score_1498 = 0.0
        sig_1498: List[str] = []
        if "ddos" in hyp_lower or "flood" in hyp_lower:
            score_1498 += 0.55
            sig_1498.append(f"Hypothesis match: {threat_hypothesis}")
        if window.request_count >= 250 or window.request_rate_per_sec >= 5.0:
            score_1498 += 0.25
            sig_1498.append(f"Volumetric rate={window.request_rate_per_sec:.1f} req/s")
        if window.unique_source_ips >= 50:
            score_1498 += 0.12
            sig_1498.append(f"Distributed unique_source_ips={window.unique_source_ips}")
        for feat in ("request_count", "request_rate_per_sec", "unique_source_ips"):
            if feat in shap_by_feature:
                score_1498 += 0.08
                sig_1498.append(f"SHAP {feat} ({shap_by_feature[feat].shap_value:+.3f})")
        if score_1498 >= 0.35:
            candidates.append((min(0.99, score_1498), self.catalog["T1498"], sig_1498))

        # 2. T1499 - Endpoint DoS (Latency / 5xx Saturation)
        score_1499 = 0.0
        sig_1499: List[str] = []
        if "latency" in hyp_lower or "saturation" in hyp_lower or "ddos" in hyp_lower:
            score_1499 += 0.35 if "ddos" in hyp_lower else 0.55
            sig_1499.append(f"Service saturation signal: {threat_hypothesis}")
        if window.p95_duration_ms >= 200.0:
            score_1499 += 0.22
            sig_1499.append(f"High P95 latency={window.p95_duration_ms:.1f}ms")
        if window.error_rate_5xx >= 0.02:
            score_1499 += 0.20
            sig_1499.append(f"5xx error_rate={window.error_rate_5xx*100:.1f}%")
        for feat in ("p95_duration_ms", "mean_duration_ms", "error_rate_5xx"):
            if feat in shap_by_feature:
                score_1499 += 0.08
                sig_1499.append(f"SHAP {feat} ({shap_by_feature[feat].shap_value:+.3f})")
        if score_1499 >= 0.40:
            candidates.append((min(0.98, score_1499), self.catalog["T1499"], sig_1499))

        # 3. T1110.004 - Credential Stuffing & T1110.003 - Password Spraying
        score_stuff = 0.0
        sig_stuff: List[str] = []
        if "credential" in hyp_lower or "auth" in hyp_lower or "brute" in hyp_lower:
            score_stuff += 0.55
            sig_stuff.append(f"Hypothesis match: {threat_hypothesis}")
        if window.auth_failure_count >= 10:
            score_stuff += 0.25
            sig_stuff.append(f"auth_failure_count={window.auth_failure_count}")
        if window.bot_agent_ratio >= 0.3:
            score_stuff += 0.12
            sig_stuff.append(f"bot_agent_ratio={window.bot_agent_ratio*100:.0f}%")
        for feat in ("auth_failure_count", "error_rate_4xx", "bot_agent_ratio"):
            if feat in shap_by_feature:
                score_stuff += 0.08
                sig_stuff.append(f"SHAP {feat} ({shap_by_feature[feat].shap_value:+.3f})")
        if score_stuff >= 0.35:
            candidates.append((min(0.99, score_stuff), self.catalog["T1110.004"], sig_stuff))
            if window.unique_users >= 20:
                spray_score = min(0.92, score_stuff - 0.08)
                candidates.append(
                    (
                        spray_score,
                        self.catalog["T1110.003"],
                        sig_stuff + [f"Broad unique_users={window.unique_users}"],
                    )
                )

        # 4. T1595.002 - Active Scanning & T1580 - Cloud Discovery & T1078.004 - Valid Cloud Accounts
        score_recon = 0.0
        sig_recon: List[str] = []
        if "reconnaissance" in hyp_lower or "probing" in hyp_lower or "scan" in hyp_lower:
            score_recon += 0.55
            sig_recon.append(f"Hypothesis match: {threat_hypothesis}")
        if window.off_hour_ratio >= 0.3:
            score_recon += 0.20
            sig_recon.append(f"off_hour_ratio={window.off_hour_ratio*100:.0f}%")
        if window.error_rate_4xx >= 0.15:
            score_recon += 0.15
            sig_recon.append(f"error_rate_4xx={window.error_rate_4xx*100:.1f}%")
        if "off_hour_ratio" in shap_by_feature:
            score_recon += 0.10
            sig_recon.append(f"SHAP off_hour_ratio ({shap_by_feature['off_hour_ratio'].shap_value:+.3f})")
        if score_recon >= 0.35:
            candidates.append((min(0.98, score_recon), self.catalog["T1595.002"], sig_recon))
            candidates.append((min(0.88, score_recon - 0.10), self.catalog["T1580"], sig_recon))
            if window.off_hour_ratio >= 0.5 and window.unique_users >= 1:
                candidates.append(
                    (
                        0.68,
                        self.catalog["T1078.004"],
                        [f"Off-hour authenticated usage ({window.unique_users} principals)"],
                    )
                )

        # 5. T1048 - Exfiltration Over Alternative Protocol & T1530 - Data from Cloud Storage
        score_exfil = 0.0
        sig_exfil: List[str] = []
        if "exfiltration" in hyp_lower:
            score_exfil += 0.55
            sig_exfil.append(f"Hypothesis match: {threat_hypothesis}")
        if window.total_response_bytes >= 1_000_000 or window.mean_response_bytes >= 50_000:
            mb = window.total_response_bytes / (1024 * 1024)
            score_exfil += 0.28
            sig_exfil.append(f"Egress volume={mb:.2f} MB (mean={window.mean_response_bytes:.0f} B)")
        for feat in ("total_response_bytes", "mean_response_bytes"):
            if feat in shap_by_feature:
                score_exfil += 0.10
                sig_exfil.append(f"SHAP {feat} ({shap_by_feature[feat].shap_value:+.3f})")
        if score_exfil >= 0.35:
            candidates.append((min(0.99, score_exfil), self.catalog["T1048"], sig_exfil))
            candidates.append((min(0.93, score_exfil - 0.06), self.catalog["T1530"], sig_exfil))

        # Generic multivariate anomaly fallback
        if not candidates:
            fallback_sig = [
                f"SHAP {a.feature_name} ({a.shap_value:+.3f})" for a in attributions[:2]
            ] or [f"Multivariate anomaly: {threat_hypothesis}"]
            candidates.append((0.60, self.catalog["T1078.004"], fallback_sig))

        # Sort highest confidence first and deduplicate techniques
        candidates.sort(key=lambda item: item[0], reverse=True)
        seen_ids = set()
        matches: List[MITREMappingMatch] = []
        for idx, (conf, tech, sigs) in enumerate(candidates):
            if tech.technique_id in seen_ids:
                continue
            seen_ids.add(tech.technique_id)
            matches.append(
                MITREMappingMatch(
                    technique=tech,
                    confidence=round(conf, 3),
                    matched_signals=sigs,
                    is_primary=(len(matches) == 0),
                )
            )

        tactics: List[str] = []
        for m in matches:
            label = f"{m.technique.tactic_id}: {m.technique.tactic_name}"
            if label not in tactics:
                tactics.append(label)

        return MITREAssessment(
            alert_id=alert_id,
            threat_hypothesis=threat_hypothesis,
            primary_technique=matches[0],
            secondary_techniques=matches[1:],
            tactics_involved=tactics,
        )

    def get_matrix_coverage(self, alerts: Sequence[ThreatAlert]) -> Dict[str, Any]:
        """Aggregate MITRE ATT&CK tactic & technique hit counts across alerts."""
        assessments = [self.map_alert(a) for a in alerts]
        hit_counts: Dict[str, int] = {}
        max_conf: Dict[str, float] = {}
        alert_refs: Dict[str, List[str]] = {}

        for assess in assessments:
            all_matches = [assess.primary_technique] + assess.secondary_techniques
            for m in all_matches:
                tid = m.technique.technique_id
                hit_counts[tid] = hit_counts.get(tid, 0) + 1
                max_conf[tid] = max(max_conf.get(tid, 0.0), m.confidence)
                if assess.alert_id:
                    alert_refs.setdefault(tid, []).append(assess.alert_id)

        matrix_columns: List[Dict[str, Any]] = []
        for tactic_id, tactic_name in TACTIC_ORDER:
            tech_entries = []
            for tech in self.catalog.values():
                if tech.tactic_id == tactic_id:
                    tid = tech.technique_id
                    tech_entries.append(
                        {
                            "technique_id": tid,
                            "name": tech.name,
                            "hit_count": hit_counts.get(tid, 0),
                            "max_confidence": max_conf.get(tid, 0.0),
                            "alert_ids": alert_refs.get(tid, []),
                            "reference_url": tech.reference_url,
                        }
                    )
            matrix_columns.append(
                {
                    "tactic_id": tactic_id,
                    "tactic_name": tactic_name,
                    "techniques": tech_entries,
                    "total_hits": sum(t["hit_count"] for t in tech_entries),
                }
            )

        observed_techniques = sorted(hit_counts.keys())
        return {
            "total_alerts_mapped": len(assessments),
            "observed_techniques_count": len(observed_techniques),
            "total_catalog_techniques": len(self.catalog),
            "observed_techniques": observed_techniques,
            "matrix": matrix_columns,
        }

    def export_navigator_layer(
        self,
        alerts: Sequence[ThreatAlert],
        layer_name: str = "CloudPulse Detected MITRE ATT&CK Coverage",
    ) -> Dict[str, Any]:
        """Export an ATT&CK Navigator v4.5 compatible heatmap JSON layer."""
        coverage = self.get_matrix_coverage(alerts)
        techniques_payload: List[Dict[str, Any]] = []

        for col in coverage["matrix"]:
            for tech in col["techniques"]:
                hits = tech["hit_count"]
                score = min(100, int(round(tech["max_confidence"] * 100))) if hits > 0 else 0
                color = "#EF4444" if score >= 80 else ("#F59E0B" if hits > 0 else "")
                entry: Dict[str, Any] = {
                    "techniqueID": tech["technique_id"],
                    "tactic": col["tactic_name"].lower().replace(" ", "-"),
                    "score": score,
                    "comment": f"Hits: {hits} | Max Confidence: {tech['max_confidence']:.2f}",
                    "enabled": True,
                }
                if color:
                    entry["color"] = color
                techniques_payload.append(entry)

        return {
            "name": layer_name,
            "versions": {"attack": "15", "navigator": "4.9.5", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": "Automated MITRE ATT&CK technique telemetry mapping generated by CloudPulse.",
            "sorting": 3,
            "layout": {"layout": "side", "showID": True, "showName": True},
            "techniques": techniques_payload,
            "gradient": {
                "colors": ["#38BDF8", "#F59E0B", "#EF4444"],
                "minValue": 0,
                "maxValue": 100,
            },
        }
