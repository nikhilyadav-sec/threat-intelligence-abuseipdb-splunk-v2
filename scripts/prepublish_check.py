#!/usr/bin/env python3
"""
Pre-publish validation for ThreatIntelligenceProject_v2.
Checks structure, basic secret hygiene, and unit tests.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import List, Tuple


ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "README.md",
    ".env.example",
    ".gitignore",
    "scripts/ioc_pipeline.py",
    "scripts/risk.py",
    "scripts/requirements.txt",
    "tests/test_risk_level.py",
    "documentation/recruiter_demo_runbook.md",
    "documentation/splunk_dashboard_alert_guide.md",
    "documentation/publish_checklist.md",
]

SKIP_DIRS = {".git", "venv", "__pycache__"}
SKIP_FILES = {".env"}

SENSITIVE_KEYS = {"splunk_hec_token", "abuseipdb_api_key", "api_key", "password"}
PLACEHOLDER_PREFIXES = ("YOUR_", "CHANGEME")


def check_required_files() -> List[str]:
    missing = []
    for rel in REQUIRED_FILES:
        if not (ROOT / rel).exists():
            missing.append(rel)
    return missing


def check_secret_hygiene() -> List[Tuple[str, str]]:
    findings: List[Tuple[str, str]] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name in SKIP_FILES:
            continue
        if path.suffix in {".pyc", ".exe"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip().lower()
            value = value.strip()
            if key not in SENSITIVE_KEYS:
                continue
            if not value:
                continue
            if value.upper().startswith(PLACEHOLDER_PREFIXES):
                continue
            findings.append((str(path.relative_to(ROOT)), line))
    return findings


def run_tests() -> Tuple[bool, str]:
    cmd = [sys.executable, "-m", "unittest", "tests.test_risk_level"]
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    ok = result.returncode == 0
    output = (result.stdout + "\n" + result.stderr).strip()
    return ok, output


def main() -> int:
    print("== Pre-publish Check ==")
    failures = 0

    missing = check_required_files()
    if missing:
        failures += 1
        print("[FAIL] Missing required files:")
        for rel in missing:
            print(f"  - {rel}")
    else:
        print("[PASS] Required files present")

    leaks = check_secret_hygiene()
    if leaks:
        failures += 1
        print("[FAIL] Possible secrets found in tracked files:")
        for rel, line in leaks[:20]:
            print(f"  - {rel}: {line}")
        if len(leaks) > 20:
            print(f"  ... and {len(leaks) - 20} more")
    else:
        print("[PASS] No obvious secrets found outside .env")

    tests_ok, test_output = run_tests()
    if tests_ok:
        print("[PASS] Unit tests")
    else:
        failures += 1
        print("[FAIL] Unit tests")
        print(test_output)

    print("\nSummary:", "PASS" if failures == 0 else "FAIL")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
