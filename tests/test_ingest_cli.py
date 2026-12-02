"""Unit and integration tests for Day 17 Offline Log Forensics CLI (`cloudpulse-ingest`)."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
import pytest

from ingest.cli import (
    collect_input_files,
    ingest_and_replay_files,
    main,
    read_log_file_text,
)
from ingest.parsers import LogFormat


def _build_alb_ddos_lines(count: int = 120) -> str:
    """Create realistic AWS ALB HTTP 503 / DDoS burst lines across distinct IPs."""
    lines = []
    for i in range(count):
        sec = i % 60
        ip = f"198.51.{(i // 250) + 1}.{(i % 250) + 1}"
        lines.append(
            f'https 2026-12-01T14:00:{sec:02d}.000000Z app/cloudpulse-prod/50dc6c495c0c9188 '
            f"{ip}:54321 10.0.1.12:8080 0.005 0.350 0.005 503 503 512 4096 "
            f'"GET https://api.cloudpulse.io:443/api/v1/orders/create HTTP/2.0" '
            f'"python-requests/2.31.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 '
            f'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api/abc '
            f'"Root=1-6569-{i}" "api.cloudpulse.io" "-" 0 2026-12-01T14:00:{sec:02d}.000000Z '
            f'"forward" "-" "-"'
        )
    return "\n".join(lines)


def _build_alb_nominal_lines(minutes: int = 4, per_min: int = 10) -> str:
    """Create clean daytime AWS ALB access logs matching baseline workloads."""
    lines = []
    for m in range(minutes):
        for i in range(per_min):
            sec = (i * 5) % 60
            ip = f"10.0.1.{10 + i}"
            lines.append(
                f'https 2026-12-01T14:{m:02d}:{sec:02d}.000000Z app/cloudpulse-prod/50dc6c495c0c9188 '
                f"{ip}:54321 10.0.1.12:8080 0.002 0.036 0.002 200 200 512 2048 "
                f'"GET https://api.cloudpulse.io:443/api/v1/workloads/status HTTP/2.0" '
                f'"Mozilla/5.0 Chrome/124.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 '
                f'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api/abc '
                f'"Root=1-ok-{m}-{i}" "api.cloudpulse.io" "-" 0 2026-12-01T14:{m:02d}:{sec:02d}.000000Z '
                f'"forward" "-" "-"'
            )
    return "\n".join(lines)


def test_collect_input_files_and_gzip_reading(tmp_path: Path) -> None:
    """Verify directory traversal, recursive flag, deduplication, and .gz decompression."""
    sub = tmp_path / "nested"
    sub.mkdir()

    plain_file = tmp_path / "alb.log"
    plain_file.write_text("line1\nline2\n", encoding="utf-8")

    gz_file = sub / "cloudtrail.json.gz"
    with gzip.open(gz_file, "wt", encoding="utf-8") as f:
        f.write('{"Records": []}')

    non_recursive = collect_input_files([str(tmp_path)], recursive=False)
    assert non_recursive == [plain_file]

    recursive = collect_input_files([str(tmp_path), str(plain_file)], recursive=True)
    assert recursive == [plain_file, gz_file]  # Deduplicated

    assert read_log_file_text(gz_file) == '{"Records": []}'

    with pytest.raises(FileNotFoundError):
        collect_input_files([str(tmp_path / "does_not_exist.log")])


def test_replay_detects_alb_ddos_with_shap_attribution(tmp_path: Path) -> None:
    """Verify offline forensic replay parses ALB DDoS logs and produces SHAP-enriched alerts."""
    alb_file = tmp_path / "alb_attack.log"
    alb_file.write_text(_build_alb_ddos_lines(count=150), encoding="utf-8")

    report = ingest_and_replay_files(
        input_paths=[str(alb_file)],
        log_format=LogFormat.AUTO,
        window_size_seconds=60.0,
        hop_seconds=30.0,
    )

    assert report.parse_summary["parsed_count"] == 150
    assert report.parse_summary["format_breakdown"] == {"alb_access": 150}
    assert report.windows_evaluated >= 1
    assert len(report.alerts) >= 1

    alert = report.alerts[0]
    assert len(alert.top_contributions) >= 1
    assert alert.threat_hypothesis
    assert alert.recommended_mitigation


def test_replay_cloudtrail_gzip_with_custom_baseline(tmp_path: Path) -> None:
    """Verify CloudTrail .json.gz replay with --baseline calibration passes clean traffic cleanly."""
    baseline_records = [
        {
            "eventID": f"ct-base-{m}-{i}",
            "eventTime": f"2026-12-01T14:{m:02d}:{(i * 8) % 60:02d}Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": "DescribeInstances",
            "readOnly": True,
            "sourceIPAddress": f"10.0.1.{10 + i}",
            "userAgent": "aws-cli/2.15.0 Python/3.11",
            "userIdentity": {"arn": f"arn:aws:iam::123456789012:user/dev-{i % 3}"},
        }
        for m in range(5)
        for i in range(6)
    ]
    baseline_gz = tmp_path / "cloudtrail_baseline.json.gz"
    with gzip.open(baseline_gz, "wt", encoding="utf-8") as f:
        json.dump({"Records": baseline_records}, f)

    clean_eval = [
        {
            "eventID": f"ct-ok-{i}",
            "eventTime": f"2026-12-01T14:10:{(i * 8) % 60:02d}Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": "DescribeInstances",
            "readOnly": True,
            "sourceIPAddress": f"10.0.1.{10 + i}",
            "userAgent": "aws-cli/2.15.0 Python/3.11",
            "userIdentity": {"arn": f"arn:aws:iam::123456789012:user/dev-{i % 3}"},
        }
        for i in range(6)
    ]
    clean_gz = tmp_path / "cloudtrail_nominal.json.gz"
    with gzip.open(clean_gz, "wt", encoding="utf-8") as f:
        json.dump({"Records": clean_eval}, f)

    report = ingest_and_replay_files(
        input_paths=[str(clean_gz)],
        baseline_paths=[str(baseline_gz)],
        window_size_seconds=60.0,
        hop_seconds=60.0,
    )
    assert report.parse_summary["parsed_count"] == 6
    assert report.parse_summary["format_breakdown"] == {"cloudtrail": 6}
    assert report.windows_evaluated >= 1
    assert len(report.alerts) == 0


def test_cli_main_json_output_and_fail_on_threat(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify CLI --json, --output-json, and --fail-on-threat exit codes."""
    attack_file = tmp_path / "ddos_alb.log"
    attack_file.write_text(_build_alb_ddos_lines(count=150), encoding="utf-8")
    out_json = tmp_path / "reports" / "forensic_report.json"

    exit_code = main(
        [
            str(attack_file),
            "--json",
            "--output-json",
            str(out_json),
            "--fail-on-threat",
        ]
    )
    assert exit_code == 2  # Threat detected triggers fail-on-threat exit code 2
    assert out_json.exists()

    captured = capsys.readouterr()
    stdout_payload = json.loads(captured.out)
    file_payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert stdout_payload["alerts_detected"] >= 1
    assert file_payload["parse_summary"]["parsed_count"] == 150


def test_cli_main_rich_output_and_error_handling(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify terminal formatting on clean baseline-calibrated logs and exit code 1 on missing path."""
    base_alb = tmp_path / "alb_baseline.log"
    base_alb.write_text(_build_alb_nominal_lines(minutes=5, per_min=10), encoding="utf-8")

    clean_alb = tmp_path / "alb_clean.log"
    clean_alb.write_text(_build_alb_nominal_lines(minutes=1, per_min=10), encoding="utf-8")

    ok_code = main(
        [
            str(clean_alb),
            "--baseline",
            str(base_alb),
            "--window-size",
            "60",
            "--hop",
            "60",
            "--fail-on-threat",
        ]
    )
    assert ok_code == 0
    captured = capsys.readouterr()
    assert "CloudPulse Offline Log Forensics Summary" in captured.out

    err_code = main([str(tmp_path / "missing.log")])
    assert err_code == 1
