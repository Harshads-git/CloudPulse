"""Unit and integration tests for Universal Cloud Log Parsers (Day 16).

Tests parsing and normalization for:
- AWS VPC Flow Logs (v2 default and v5 custom/extended schemas)
- AWS Application Load Balancer (ALB) Access Logs
- AWS CloudTrail Management & Data Events
- UniversalLogIngestor auto-detection and FastAPI /ingest/raw endpoint
"""

from __future__ import annotations

import json
from fastapi.testclient import TestClient
import pytest

from api.main import app
from api.schemas import HttpMethod, UserAgentCategory
from engine.windowing import TemporalWindowAggregator
from ingest.parsers import (
    ALBLogParser,
    CloudTrailParser,
    LogFormat,
    UniversalLogIngestor,
    VPCFlowLogParser,
    classify_user_agent,
)


def test_user_agent_classification() -> None:
    """Verify User-Agent classification across bot, CLI, mobile, browser, and unknown."""
    assert classify_user_agent("sqlmap/1.7.2#stable (https://sqlmap.org)") == UserAgentCategory.AUTOMATED_BOT
    assert classify_user_agent("python-requests/2.31.0") == UserAgentCategory.AUTOMATED_BOT
    assert classify_user_agent("aws-cli/2.15.0 Python/3.11.6") == UserAgentCategory.CLI_SDK
    assert classify_user_agent("okhttp/4.12.0 Android") == UserAgentCategory.MOBILE_APP
    assert classify_user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0") == UserAgentCategory.BROWSER
    assert classify_user_agent("-") == UserAgentCategory.UNKNOWN
    assert classify_user_agent(None) == UserAgentCategory.UNKNOWN


def test_vpc_flow_v2_accept_reject_and_nodata() -> None:
    """Verify AWS VPC Flow v2 ACCEPT, REJECT, and NODATA handling."""
    parser = VPCFlowLogParser()

    accept_line = (
        "2 123456789012 eni-0a1b2c3d4e5f67890 198.51.100.42 10.0.1.15 "
        "54321 443 6 20 14200 1700000000 1700000060 ACCEPT OK"
    )
    ev_accept = parser.parse_record(accept_line)
    assert ev_accept is not None
    assert ev_accept.source_ip == "198.51.100.42"
    assert ev_accept.endpoint == "net://tcp/443"
    assert ev_accept.status_code == 200
    assert ev_accept.error_code is None
    assert ev_accept.request_bytes == 14200
    assert ev_accept.user_identity == "aws-vpc:123456789012/eni-0a1b2c3d4e5f67890"

    reject_line = (
        "2 123456789012 eni-0a1b2c3d4e5f67890 203.0.113.99 10.0.1.15 "
        "44112 22 6 4 240 1700000010 1700000012 REJECT OK"
    )
    ev_reject = parser.parse_record(reject_line)
    assert ev_reject is not None
    assert ev_reject.endpoint == "net://tcp/22"
    assert ev_reject.status_code == 403
    assert ev_reject.error_code == "NetworkRejected"

    nodata_line = "2 123456789012 eni-0a1b2c3d4e5f67890 - - - - - - - 1700000000 1700000060 - NODATA"
    assert parser.parse_record(nodata_line) is None


def test_vpc_flow_v5_header_driven_egress_exfiltration() -> None:
    """Verify VPC Flow v5 dynamic header mapping and egress byte attribution."""
    ingestor = UniversalLogIngestor()
    v5_payload = "\n".join(
        [
            "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status vpc-id instance-id pkt-srcaddr region pkt-dst-aws-service flow-direction",
            "5 123456789012 eni-abc123 10.0.1.50 52.95.110.1 48200 443 6 1500 52428800 1700000100 1700000120 ACCEPT OK vpc-9988 i-0deadbeef 10.0.1.50 us-east-1 S3 egress",
        ]
    )
    res = ingestor.ingest_payload(v5_payload)
    assert res.detected_format == LogFormat.VPC_FLOW_V5
    assert res.parsed_count == 1
    assert res.skipped_count == 1  # Header row skipped cleanly
    assert res.error_count == 0

    ev = res.events[0]
    assert ev.source_ip == "10.0.1.50"
    assert ev.service_name == "vpc-s3"
    assert ev.http_method == HttpMethod.POST
    assert ev.response_bytes == 52428800
    assert ev.user_identity == "aws-vpc:123456789012/i-0deadbeef"


def test_alb_access_log_parsing_ipv4_ipv6_and_bot_ua() -> None:
    """Verify AWS ALB access log parsing with quoted request, UA, and latency math."""
    parser = ALBLogParser()

    alb_bot_line = (
        'https 2026-12-01T03:15:30.123456Z app/cloudpulse-prod/50dc6c495c0c9188 '
        '198.51.100.77:54321 10.0.1.12:8080 0.002 0.045 0.001 401 401 640 310 '
        '"POST https://api.cloudpulse.io:443/api/v1/auth/login?retry=1 HTTP/2.0" '
        '"python-requests/2.31.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 '
        'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api/abc '
        '"Root=1-6569-abc" "api.cloudpulse.io" "-" 0 2026-12-01T03:15:30.075000Z '
        '"forward" "-" "-"'
    )
    ev = parser.parse_record(alb_bot_line)
    assert ev is not None
    assert ev.source_ip == "198.51.100.77"
    assert ev.service_name == "cloudpulse-prod"
    assert ev.endpoint == "/api/v1/auth/login"
    assert ev.http_method == HttpMethod.POST
    assert ev.status_code == 401
    assert ev.error_code == "Unauthorized"
    assert ev.request_bytes == 640
    assert ev.response_bytes == 310
    assert ev.duration_ms == pytest.approx(48.0, abs=0.1)
    assert ev.user_agent_category == UserAgentCategory.AUTOMATED_BOT

    alb_ipv6_line = (
        'h2 2026-12-01T14:00:00.000000Z app/cloudpulse-prod/50dc6c495c0c9188 '
        '[2001:db8::42]:60123 - -1 -1 -1 503 - 128 0 '
        '"GET https://api.cloudpulse.io:443/healthz HTTP/2.0" '
        '"Mozilla/5.0 Chrome/124.0" - - - "Root=1-2" "api.cloudpulse.io" "-" '
        '0 2026-12-01T14:00:00.000000Z "fixed-response" "-" "TargetTimeout"'
    )
    ev6 = parser.parse_record(alb_ipv6_line)
    assert ev6 is not None
    assert ev6.source_ip == "2001:db8::42"
    assert ev6.status_code == 503
    assert ev6.error_code == "TargetTimeout"
    assert ev6.user_agent_category == UserAgentCategory.BROWSER


def test_cloudtrail_records_bundle_and_failure_inference() -> None:
    """Verify AWS CloudTrail {'Records': [...]} parsing including ConsoleLogin failure and S3 bytes."""
    bundle = {
        "Records": [
            {
                "eventID": "ct-001",
                "eventTime": "2026-12-01T03:10:00Z",
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "sourceIPAddress": "203.0.113.55",
                "userAgent": "Mozilla/5.0 Firefox/121.0",
                "userIdentity": {"type": "IAMUser", "userName": "finance-admin"},
                "responseElements": {"ConsoleLogin": "Failure"},
            },
            {
                "eventID": "ct-002",
                "eventTime": "2026-12-01T03:11:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "readOnly": True,
                "sourceIPAddress": "198.51.100.88",
                "userAgent": "aws-cli/2.15.0 Python/3.11",
                "userIdentity": {
                    "type": "AssumedRole",
                    "arn": "arn:aws:sts::123456789012:assumed-role/data-export/session1",
                },
                "additionalEventData": {"bytesTransferredOut": 104857600},
            },
            {
                "eventID": "ct-003",
                "eventTime": "2026-12-01T03:12:00Z",
                "eventSource": "iam.amazonaws.com",
                "eventName": "CreateAccessKey",
                "sourceIPAddress": "198.51.100.88",
                "userAgent": "boto3/1.34.0",
                "userIdentity": {"type": "IAMUser", "userName": "compromised-user"},
                "errorCode": "AccessDenied",
            },
        ]
    }

    ingestor = UniversalLogIngestor()
    res = ingestor.ingest_payload(bundle)
    assert res.detected_format == LogFormat.CLOUDTRAIL
    assert res.parsed_count == 3
    assert res.error_count == 0

    ev_login, ev_s3, ev_iam = res.events
    assert ev_login.status_code == 401
    assert ev_login.error_code == "AuthFailure"
    assert ev_login.user_identity == "finance-admin"

    assert ev_s3.http_method == HttpMethod.GET
    assert ev_s3.response_bytes == 104857600
    assert ev_s3.user_agent_category == UserAgentCategory.CLI_SDK
    assert ev_s3.service_name == "aws-s3"

    assert ev_iam.http_method == HttpMethod.POST
    assert ev_iam.status_code == 403
    assert ev_iam.error_code == "AccessDenied"


def test_universal_ingestor_mixed_errors_and_window_aggregation() -> None:
    """Verify exact error counts beyond sample cap and end-to-end window aggregation."""
    ingestor = UniversalLogIngestor()
    bad_lines = ["malformed-line-xyz" for _ in range(30)]
    bad_res = ingestor.ingest_payload(bad_lines)
    assert bad_res.parsed_count == 0
    assert bad_res.error_count == 30
    assert len(bad_res.errors) == 25  # Capped sample diagnostic list

    # Mixed VPC + CloudTrail JSONL feeding into TemporalWindowAggregator
    ct_record = json.dumps(
        {
            "eventTime": "2026-12-01T14:00:10Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": "DescribeInstances",
            "sourceIPAddress": "10.0.1.10",
            "userAgent": "aws-cli/2.15.0",
            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/ops"},
        }
    )
    vpc_line = "2 123456789012 eni-1 10.0.1.10 10.0.2.20 55555 443 6 12 4096 1796133620 1796133625 ACCEPT OK"
    mixed_res = ingestor.ingest_payload([ct_record, vpc_line])
    assert mixed_res.parsed_count == 2
    assert mixed_res.format_breakdown == {"cloudtrail": 1, "vpc_flow_v2": 1}

    aggregator = TemporalWindowAggregator(window_size_seconds=60.0, hop_seconds=60.0)
    windows = aggregator.aggregate_batch(mixed_res.events)
    assert len(windows) >= 1
    assert windows[0].request_count >= 1


def test_api_ingest_raw_endpoint() -> None:
    """Integration test for FastAPI POST /ingest/raw endpoint."""
    with TestClient(app) as client:
        # 1. Valid AWS VPC Flow Log batch
        vpc_payload = (
            "2 123456789012 eni-111 198.51.100.10 10.0.1.5 51234 443 6 10 2500 1700000000 1700000005 ACCEPT OK\n"
            "2 123456789012 eni-111 198.51.100.11 10.0.1.5 51235 22 6 2 120 1700000001 1700000002 REJECT OK\n"
        )
        resp = client.post("/ingest/raw", json={"payload": vpc_payload, "enqueue": True})
        assert resp.status_code == 202
        data = resp.json()
        assert data["status"] == "accepted"
        assert data["detected_format"] == "vpc_flow_v2"
        assert data["parsed_count"] == 2
        assert len(data["queue_message_ids"]) == 2

        # 2. Invalid format returns 400
        bad_fmt = client.post("/ingest/raw", json={"payload": vpc_payload, "log_format": "unknown_fmt"})
        assert bad_fmt.status_code == 400

        # 3. Unparseable records return 422
        bad_data = client.post("/ingest/raw", json={"payload": "not valid cloud log\nanother bad line"})
        assert bad_data.status_code == 422
