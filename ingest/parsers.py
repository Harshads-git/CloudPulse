"""Universal Cloud Log Parsers for AWS VPC Flow Logs, ALB Access Logs, and CloudTrail.

Normalizes heterogeneous real-world enterprise cloud log formats into validated
`CloudTelemetryLog` instances ready for temporal window aggregation and dual-tier
threat detection.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import Enum
import json
import re
import shlex
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from api.schemas import CloudTelemetryLog, HttpMethod, UserAgentCategory


class LogFormat(str, Enum):
    """Supported cloud log formats."""

    AUTO = "auto"
    VPC_FLOW_V2 = "vpc_flow_v2"
    VPC_FLOW_V5 = "vpc_flow_v5"
    ALB_ACCESS = "alb_access"
    CLOUDTRAIL = "cloudtrail"
    CLOUDPULSE_JSON = "cloudpulse_json"


class ParseResult(BaseModel):
    """Structured summary and normalized output from parsing raw cloud logs."""

    detected_format: LogFormat
    events: List[CloudTelemetryLog] = Field(default_factory=list)
    total_records_seen: int = 0
    parsed_count: int = 0
    skipped_count: int = 0
    error_count: int = 0
    errors: List[str] = Field(default_factory=list)
    format_breakdown: Dict[str, int] = Field(default_factory=dict)


# Canonical AWS VPC Flow Log v2 fields (14 positional tokens)
VPC_FLOW_V2_FIELDS: Tuple[str, ...] = (
    "version",
    "account-id",
    "interface-id",
    "srcaddr",
    "dstaddr",
    "srcport",
    "dstport",
    "protocol",
    "packets",
    "bytes",
    "start",
    "end",
    "action",
    "log-status",
)

# Extended AWS VPC Flow Log v5 full layout (29 positional tokens)
VPC_FLOW_V5_EXTENDED_FIELDS: Tuple[str, ...] = VPC_FLOW_V2_FIELDS + (
    "vpc-id",
    "subnet-id",
    "instance-id",
    "tcp-flags",
    "type",
    "pkt-srcaddr",
    "pkt-dstaddr",
    "region",
    "az-id",
    "sublocation-type",
    "sublocation-id",
    "pkt-src-aws-service",
    "pkt-dst-aws-service",
    "flow-direction",
    "traffic-path",
)

IANA_PROTOCOL_MAP: Dict[str, str] = {
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "47": "gre",
    "50": "esp",
    "58": "ipv6-icmp",
}

ALB_PROTOCOLS = frozenset({"http", "https", "h2", "ws", "wss"})

_BOT_UA_KEYWORDS = (
    "bot",
    "crawler",
    "spider",
    "curl",
    "wget",
    "python-requests",
    "httpx",
    "aiohttp",
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "gobuster",
    "ffuf",
    "zgrab",
    "scrapy",
    "go-http-client",
    "nuclei",
    "headless",
)
_CLI_UA_KEYWORDS = ("aws-cli", "boto3", "botocore", "aws-sdk", "terraform", "powershell", "gcloud")
_MOBILE_UA_KEYWORDS = ("okhttp", "alamofire", "cfnetwork", "mobile", "iphone", "android", "dalvik")
_BROWSER_UA_KEYWORDS = ("mozilla", "chrome", "safari", "firefox", "edg/", "opera")

_ALB_QUOTED_TOKEN_RE = re.compile(r'"([^"]*)"|(\S+)')


def classify_user_agent(user_agent: Optional[str]) -> UserAgentCategory:
    """Categorize raw User-Agent string into a normalized UserAgentCategory."""
    if not user_agent or user_agent.strip() in ("", "-"):
        return UserAgentCategory.UNKNOWN

    ua_lower = user_agent.lower()
    if any(kw in ua_lower for kw in _BOT_UA_KEYWORDS):
        return UserAgentCategory.AUTOMATED_BOT
    if any(kw in ua_lower for kw in _CLI_UA_KEYWORDS):
        return UserAgentCategory.CLI_SDK
    if any(kw in ua_lower for kw in _MOBILE_UA_KEYWORDS):
        return UserAgentCategory.MOBILE_APP
    if any(kw in ua_lower for kw in _BROWSER_UA_KEYWORDS):
        return UserAgentCategory.BROWSER
    return UserAgentCategory.UNKNOWN


def _safe_int(value: Any, default: int = 0) -> int:
    """Parse an integer safely, treating '-' or None as default."""
    if value is None or value == "" or value == "-":
        return default
    try:
        return int(float(value))
    except (ValueError, TypeError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    """Parse a float safely, treating '-' or None as default."""
    if value is None or value == "" or value == "-":
        return default
    try:
        return float(value)
    except (ValueError, TypeError):
        return default


def _parse_iso_timestamp(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp string or epoch seconds into a UTC datetime."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned.isdigit():
            return datetime.fromtimestamp(int(cleaned), tz=timezone.utc)
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    raise ValueError(f"Unsupported timestamp value: {value!r}")


def _extract_ip_from_host_port(host_port: str) -> str:
    """Strip port suffix from IPv4 ('1.2.3.4:80') or bracketed IPv6 ('[::1]:80')."""
    if not host_port or host_port == "-":
        return "0.0.0.0"
    if host_port.startswith("["):
        end_bracket = host_port.find("]")
        return host_port[1:end_bracket] if end_bracket != -1 else host_port
    if host_port.count(":") == 1:
        return host_port.split(":", 1)[0]
    return host_port


def _parse_http_method(method_raw: Optional[str], fallback: HttpMethod = HttpMethod.GET) -> HttpMethod:
    """Convert raw method string into HttpMethod enum safely."""
    if not method_raw:
        return fallback
    try:
        return HttpMethod(method_raw.upper())
    except ValueError:
        return fallback


class BaseLogParser(ABC):
    """Abstract base parser converting raw log lines/dicts into CloudTelemetryLog."""

    format_name: LogFormat

    @abstractmethod
    def parse_record(self, record: Union[str, Dict[str, Any]]) -> Optional[CloudTelemetryLog]:
        """Parse one log record; return None for skippable non-event rows (headers/NODATA)."""


class VPCFlowLogParser(BaseLogParser):
    """Parser for AWS VPC Flow Logs supporting v2 default and v5 custom/extended schemas."""

    format_name = LogFormat.VPC_FLOW_V2

    def __init__(self, field_names: Optional[Sequence[str]] = None) -> None:
        """Initialize parser with optional custom v5 field order."""
        self.custom_fields: Optional[Tuple[str, ...]] = (
            tuple(field_names) if field_names else None
        )

    @staticmethod
    def is_header_line(line: str) -> bool:
        """Check whether a space-separated line is a VPC Flow Log column header."""
        tokens = line.strip().split()
        return len(tokens) >= 4 and tokens[0] == "version" and "srcaddr" in tokens

    def configure_from_header(self, header_line: str) -> Tuple[str, ...]:
        """Update parser column mapping from a VPC Flow Log header row."""
        fields = tuple(header_line.strip().split())
        self.custom_fields = fields
        return fields

    def parse_record(self, record: Union[str, Dict[str, Any]]) -> Optional[CloudTelemetryLog]:
        """Parse a VPC Flow Log v2/v5 line or dict into CloudTelemetryLog."""
        if isinstance(record, dict):
            return self._from_mapping(record)

        stripped = record.strip()
        if not stripped or stripped.startswith("#"):
            return None

        if self.is_header_line(stripped):
            self.configure_from_header(stripped)
            return None

        tokens = stripped.split()
        if len(tokens) < 10:
            raise ValueError(f"VPC Flow Log record has too few fields ({len(tokens)}): {stripped[:80]}")

        fields = self._resolve_fields(tokens)
        mapping = {fields[i]: tokens[i] for i in range(min(len(fields), len(tokens)))}
        return self._from_mapping(mapping)

    def _resolve_fields(self, tokens: List[str]) -> Tuple[str, ...]:
        """Select column names matching the record layout."""
        if self.custom_fields and len(self.custom_fields) == len(tokens):
            return self.custom_fields
        if len(tokens) >= len(VPC_FLOW_V5_EXTENDED_FIELDS):
            return VPC_FLOW_V5_EXTENDED_FIELDS
        if len(tokens) > len(VPC_FLOW_V2_FIELDS):
            # Partial v5 extension: fill remaining positions with canonical v5 tail names
            return VPC_FLOW_V5_EXTENDED_FIELDS[: len(tokens)]
        return VPC_FLOW_V2_FIELDS

    def _from_mapping(self, row: Dict[str, Any]) -> Optional[CloudTelemetryLog]:
        """Convert normalized VPC Flow field mapping into CloudTelemetryLog."""
        log_status = str(row.get("log-status", row.get("log_status", "OK"))).upper()
        if log_status in ("NODATA", "SKIPDATA"):
            return None

        srcaddr = row.get("pkt-srcaddr") or row.get("srcaddr") or "-"
        if srcaddr == "-":
            srcaddr = row.get("srcaddr", "0.0.0.0")
        if srcaddr == "-":
            return None

        version = str(row.get("version", "2"))
        account_id = row.get("account-id") or row.get("account_id") or "000000000000"
        interface_id = row.get("interface-id") or row.get("interface_id") or "eni-unknown"
        instance_id = row.get("instance-id") or row.get("instance_id")
        dstport = row.get("dstport", "0")
        proto_raw = str(row.get("protocol", "6"))
        proto_name = IANA_PROTOCOL_MAP.get(proto_raw, f"proto-{proto_raw}")

        packets = max(1, _safe_int(row.get("packets"), default=1))
        byte_count = max(0, _safe_int(row.get("bytes"), default=0))
        start_ts = _safe_int(row.get("start"), default=0)
        end_ts = _safe_int(row.get("end"), default=start_ts)
        event_ts = _parse_iso_timestamp(end_ts or start_ts or datetime.now(timezone.utc))

        # Approximate per-packet RTT proxy in ms (capped to keep HTTP/network scales aligned)
        flow_span_ms = max(1.0, float(max(0, end_ts - start_ts)) * 1000.0)
        duration_ms = round(min(5000.0, flow_span_ms / packets), 2)

        action = str(row.get("action", "ACCEPT")).upper()
        is_rejected = action == "REJECT"
        status_code = 403 if is_rejected else 200
        error_code = "NetworkRejected" if is_rejected else None

        flow_direction = str(row.get("flow-direction", "unknown")).lower()
        if flow_direction == "egress":
            req_bytes, resp_bytes = min(byte_count, 512), byte_count
            method = HttpMethod.POST
        elif flow_direction == "ingress":
            req_bytes, resp_bytes = byte_count, min(byte_count, 512)
            method = HttpMethod.GET
        else:
            req_bytes, resp_bytes = byte_count, byte_count
            method = HttpMethod.GET

        aws_dst_service = row.get("pkt-dst-aws-service")
        region = row.get("region")
        if aws_dst_service and aws_dst_service != "-":
            service_name = f"vpc-{str(aws_dst_service).lower()}"
        elif region and region != "-":
            service_name = f"vpc-flow-v{version}-{region}"
        else:
            service_name = f"vpc-flow-v{version}"

        identity_suffix = instance_id if (instance_id and instance_id != "-") else interface_id
        return CloudTelemetryLog(
            timestamp=event_ts,
            source_ip=str(srcaddr),
            user_identity=f"aws-vpc:{account_id}/{identity_suffix}",
            service_name=service_name,
            endpoint=f"net://{proto_name}/{dstport}",
            http_method=method,
            status_code=status_code,
            request_bytes=req_bytes,
            response_bytes=resp_bytes,
            duration_ms=duration_ms,
            user_agent_category=UserAgentCategory.UNKNOWN,
            error_code=error_code,
        )


class ALBLogParser(BaseLogParser):
    """Parser for AWS Application Load Balancer (ALB) access log lines."""

    format_name = LogFormat.ALB_ACCESS

    @staticmethod
    def _tokenize(line: str) -> List[str]:
        """Split space-delimited ALB log line preserving quoted substrings."""
        try:
            return shlex.split(line)
        except ValueError:
            # Fallback if an unescaped quote appears inside user_agent or URL
            return [m.group(1) if m.group(1) is not None else m.group(2) for m in _ALB_QUOTED_TOKEN_RE.finditer(line)]

    def parse_record(self, record: Union[str, Dict[str, Any]]) -> Optional[CloudTelemetryLog]:
        """Parse an AWS ALB access log line into CloudTelemetryLog."""
        if isinstance(record, dict):
            return CloudTelemetryLog(**record)

        stripped = record.strip()
        if not stripped or stripped.startswith("#"):
            return None

        tokens = self._tokenize(stripped)
        if len(tokens) < 14:
            raise ValueError(f"ALB access log has too few tokens ({len(tokens)}): {stripped[:80]}")

        proto = tokens[0].lower()
        if proto not in ALB_PROTOCOLS:
            raise ValueError(f"Unrecognized ALB protocol token '{tokens[0]}'")

        timestamp = _parse_iso_timestamp(tokens[1])
        elb_full = tokens[2]
        elb_parts = elb_full.split("/")
        service_name = elb_parts[1] if len(elb_parts) >= 2 else elb_full

        source_ip = _extract_ip_from_host_port(tokens[3])

        req_proc = max(0.0, _safe_float(tokens[5], default=0.0))
        tgt_proc = max(0.0, _safe_float(tokens[6], default=0.0))
        resp_proc = max(0.0, _safe_float(tokens[7], default=0.0))
        duration_ms = round(max(0.1, (req_proc + tgt_proc + resp_proc) * 1000.0), 2)

        elb_status = _safe_int(tokens[8], default=200)
        if elb_status < 100 or elb_status > 599:
            elb_status = 200

        received_bytes = max(0, _safe_int(tokens[10], default=0))
        sent_bytes = max(0, _safe_int(tokens[11], default=0))

        # Request field: "METHOD URL PROTOCOL"
        request_parts = tokens[12].split()
        method = _parse_http_method(request_parts[0] if request_parts else "GET")
        raw_url = request_parts[1] if len(request_parts) >= 2 else "/"
        parsed_url = urlparse(raw_url)
        endpoint = parsed_url.path or "/"

        user_agent = tokens[13] if len(tokens) > 13 else "-"
        ua_category = classify_user_agent(user_agent)

        error_reason = tokens[24] if len(tokens) > 24 and tokens[24] not in ("-", "") else None
        if error_reason is None and elb_status in (401, 403):
            error_reason = "Unauthorized" if elb_status == 401 else "AccessDenied"

        return CloudTelemetryLog(
            timestamp=timestamp,
            source_ip=source_ip,
            user_identity=f"alb-client:{source_ip}",
            service_name=service_name,
            endpoint=endpoint,
            http_method=method,
            status_code=elb_status,
            request_bytes=received_bytes,
            response_bytes=sent_bytes,
            duration_ms=duration_ms,
            user_agent_category=ua_category,
            error_code=error_reason,
        )


class CloudTrailParser(BaseLogParser):
    """Parser for AWS CloudTrail management and data event JSON records."""

    format_name = LogFormat.CLOUDTRAIL

    _AUTH_ERROR_CODES = frozenset(
        {
            "AccessDenied",
            "UnauthorizedOperation",
            "Client.UnauthorizedOperation",
            "InvalidClientTokenId",
            "SignatureDoesNotMatch",
            "AuthFailure",
        }
    )

    @staticmethod
    def _infer_http_method(event_name: str, read_only: Optional[bool]) -> HttpMethod:
        """Infer REST semantic method from CloudTrail API action name."""
        if read_only is True or event_name.startswith(("Describe", "Get", "List", "Lookup", "Head", "Check")):
            return HttpMethod.GET
        if event_name.startswith(("Delete", "Remove", "Revoke", "Terminate", "Detach")):
            return HttpMethod.DELETE
        if event_name.startswith(("Update", "Modify", "Put", "Attach")):
            return HttpMethod.PUT
        return HttpMethod.POST

    @classmethod
    def _infer_status_code(cls, error_code: Optional[str], response_elements: Any) -> Tuple[int, Optional[str]]:
        """Map CloudTrail error fields and console login failures to HTTP status codes."""
        resolved_error = error_code
        if (
            resolved_error is None
            and isinstance(response_elements, dict)
            and response_elements.get("ConsoleLogin") == "Failure"
        ):
            resolved_error = "AuthFailure"

        if not resolved_error:
            return 200, None
        if resolved_error in ("InvalidClientTokenId", "AuthFailure"):
            return 401, resolved_error
        if resolved_error in cls._AUTH_ERROR_CODES or "AccessDenied" in resolved_error or "Unauthorized" in resolved_error:
            return 403, resolved_error
        if "Throttling" in resolved_error or "Rate" in resolved_error:
            return 429, resolved_error
        if "Internal" in resolved_error or "Unavailable" in resolved_error:
            return 500, resolved_error
        return 400, resolved_error

    @staticmethod
    def _extract_identity(identity_obj: Any) -> str:
        """Extract the most specific IAM principal identifier from userIdentity."""
        if not isinstance(identity_obj, dict):
            return "unknown-principal"
        for key in ("arn", "userName", "principalId", "invokedBy", "accountId"):
            val = identity_obj.get(key)
            if val:
                return str(val)
        return str(identity_obj.get("type", "unknown-principal"))

    def parse_record(self, record: Union[str, Dict[str, Any]]) -> Optional[CloudTelemetryLog]:
        """Parse a single CloudTrail JSON object (dict or JSON string)."""
        data = json.loads(record) if isinstance(record, str) else record
        if not isinstance(data, dict):
            raise ValueError(f"Expected CloudTrail dict record, got {type(data).__name__}")
        if "eventName" not in data and "eventSource" not in data:
            raise ValueError("Missing mandatory CloudTrail keys ('eventName', 'eventSource')")

        event_time = _parse_iso_timestamp(data.get("eventTime") or datetime.now(timezone.utc))
        source_ip = str(data.get("sourceIPAddress") or "0.0.0.0")
        event_source = str(data.get("eventSource") or "aws.amazonaws.com")
        short_service = event_source.removesuffix(".amazonaws.com")
        event_name = str(data.get("eventName") or "UnknownAction")

        user_identity = self._extract_identity(data.get("userIdentity"))
        method = self._infer_http_method(event_name, data.get("readOnly"))

        req_params = data.get("requestParameters")
        resp_elements = data.get("responseElements")
        additional_data = data.get("additionalEventData") or {}

        status_code, error_code = self._infer_status_code(data.get("errorCode"), resp_elements)

        req_bytes = len(json.dumps(req_params)) if req_params else 512
        bytes_out = additional_data.get("bytesTransferredOut") if isinstance(additional_data, dict) else None
        if bytes_out is not None:
            resp_bytes = _safe_int(bytes_out, default=512)
        else:
            resp_bytes = len(json.dumps(resp_elements)) if resp_elements else 512

        ua_category = classify_user_agent(data.get("userAgent"))
        duration_ms = 65.0 if status_code == 200 else 110.0

        kwargs: Dict[str, Any] = {
            "timestamp": event_time,
            "source_ip": source_ip,
            "user_identity": user_identity,
            "service_name": f"aws-{short_service}",
            "endpoint": f"/cloudtrail/{short_service}/{event_name}",
            "http_method": method,
            "status_code": status_code,
            "request_bytes": max(0, req_bytes),
            "response_bytes": max(0, resp_bytes),
            "duration_ms": duration_ms,
            "user_agent_category": ua_category,
            "error_code": error_code,
        }
        if data.get("eventID"):
            kwargs["event_id"] = str(data["eventID"])
        return CloudTelemetryLog(**kwargs)


class UniversalLogIngestor:
    """Auto-detecting universal cloud log ingestion engine."""

    def __init__(self) -> None:
        self.vpc_parser = VPCFlowLogParser()
        self.alb_parser = ALBLogParser()
        self.cloudtrail_parser = CloudTrailParser()

    @staticmethod
    def detect_record_format(record: Union[str, Dict[str, Any]]) -> LogFormat:
        """Infer the log format of an individual raw string or dictionary record."""
        if isinstance(record, dict):
            if "eventName" in record and ("eventSource" in record or "userIdentity" in record):
                return LogFormat.CLOUDTRAIL
            if "srcaddr" in record and "action" in record:
                ver = str(record.get("version", "2"))
                return LogFormat.VPC_FLOW_V5 if ver == "5" else LogFormat.VPC_FLOW_V2
            if "source_ip" in record and "endpoint" in record:
                return LogFormat.CLOUDPULSE_JSON
            raise ValueError("Unable to infer format from dictionary keys")

        stripped = record.strip()
        if stripped.startswith("{"):
            parsed = json.loads(stripped)
            return UniversalLogIngestor.detect_record_format(parsed)

        if VPCFlowLogParser.is_header_line(stripped):
            return LogFormat.VPC_FLOW_V5

        first_token = stripped.split(None, 1)[0].lower()
        if first_token in ALB_PROTOCOLS:
            return LogFormat.ALB_ACCESS
        if first_token == "2":
            return LogFormat.VPC_FLOW_V2
        if first_token in ("3", "4", "5"):
            return LogFormat.VPC_FLOW_V5
        raise ValueError(f"Unrecognized raw log line format: {stripped[:60]}")

    def ingest_payload(
        self,
        payload: Union[str, Dict[str, Any], Sequence[Union[str, Dict[str, Any]]]],
        log_format: LogFormat = LogFormat.AUTO,
    ) -> ParseResult:
        """Parse multi-line text, JSON/CloudTrail bundles, or record lists into CloudTelemetryLog."""
        records = self._expand_payload(payload)
        events: List[CloudTelemetryLog] = []
        errors: List[str] = []
        error_count = 0
        breakdown: Dict[str, int] = {}
        skipped = 0
        primary_format: Optional[LogFormat] = None

        for idx, rec in enumerate(records, start=1):
            if isinstance(rec, str) and (not rec.strip() or rec.strip().startswith("#")):
                skipped += 1
                continue

            try:
                fmt = (
                    self.detect_record_format(rec)
                    if log_format == LogFormat.AUTO
                    else log_format
                )
                if primary_format is None:
                    primary_format = fmt

                parsed = self._parse_single(rec, fmt)
                if parsed is None:
                    skipped += 1
                    continue

                events.append(parsed)
                breakdown[fmt.value] = breakdown.get(fmt.value, 0) + 1
            except Exception as err:
                error_count += 1
                if len(errors) < 25:
                    errors.append(f"Record {idx}: {err}")

        return ParseResult(
            detected_format=primary_format or (log_format if log_format != LogFormat.AUTO else LogFormat.CLOUDPULSE_JSON),
            events=events,
            total_records_seen=len(records),
            parsed_count=len(events),
            skipped_count=skipped,
            error_count=error_count,
            errors=errors,
            format_breakdown=breakdown,
        )

    def _expand_payload(
        self,
        payload: Union[str, Dict[str, Any], Sequence[Union[str, Dict[str, Any]]]],
    ) -> List[Union[str, Dict[str, Any]]]:
        """Flatten strings, CloudTrail {'Records': [...]} bundles, and JSON arrays into records."""
        if isinstance(payload, dict):
            if "Records" in payload and isinstance(payload["Records"], list):
                return payload["Records"]
            return [payload]

        if isinstance(payload, str):
            stripped = payload.strip()
            if not stripped:
                return []
            if stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                    if isinstance(obj, dict) and isinstance(obj.get("Records"), list):
                        return obj["Records"]
                    if isinstance(obj, dict):
                        return [obj]
                except json.JSONDecodeError:
                    pass  # Fall through to line-by-line JSONL / text splitting
            elif stripped.startswith("["):
                arr = json.loads(stripped)
                if isinstance(arr, list):
                    return arr
            return stripped.splitlines()

        return list(payload)

    def _parse_single(
        self,
        record: Union[str, Dict[str, Any]],
        fmt: LogFormat,
    ) -> Optional[CloudTelemetryLog]:
        """Dispatch one record to the matching format parser."""
        if fmt in (LogFormat.VPC_FLOW_V2, LogFormat.VPC_FLOW_V5):
            return self.vpc_parser.parse_record(record)
        if fmt == LogFormat.ALB_ACCESS:
            return self.alb_parser.parse_record(record)
        if fmt == LogFormat.CLOUDTRAIL:
            return self.cloudtrail_parser.parse_record(record)
        if fmt == LogFormat.CLOUDPULSE_JSON:
            data = json.loads(record) if isinstance(record, str) else record
            return CloudTelemetryLog(**data)
        raise ValueError(f"Unsupported log format: {fmt}")
