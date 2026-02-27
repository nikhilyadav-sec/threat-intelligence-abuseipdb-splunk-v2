#!/usr/bin/env python3
"""
Threat Intelligence IOC pipeline (v2)
- Fetches real AbuseIPDB blacklist data (or demo data)
- Writes IOC lookup CSV for Splunk
- Sends IOC events to Splunk HEC
"""

from __future__ import annotations

import argparse
import csv
import logging
import os
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import requests
from dotenv import load_dotenv

try:
    from scripts.risk import risk_level
except ModuleNotFoundError:
    from risk import risk_level

import urllib3


ABUSEIPDB_BLACKLIST_URL = "https://api.abuseipdb.com/api/v2/blacklist"


def str_to_bool(value: str, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def iso_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def setup_logger(log_path: Path) -> logging.Logger:
    logger = logging.getLogger("threat_intel_v2")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    return logger


class ThreatIntelPipeline:
    def __init__(self, force_live: bool = False, force_demo: bool = False) -> None:
        self.project_root = Path(__file__).resolve().parents[1]
        load_dotenv(self.project_root / ".env")

        self.logs_dir = self.project_root / "logs"
        self.lookups_dir = self.project_root / "lookups"
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.lookups_dir.mkdir(parents=True, exist_ok=True)

        log_name = datetime.now().strftime("update_%Y%m%d_%H%M%S.log")
        self.logger = setup_logger(self.logs_dir / log_name)

        env_demo = str_to_bool(os.getenv("USE_DEMO_DATA", "true"), default=True)
        self.use_demo_data = force_demo or (env_demo and not force_live)

        self.demo_ioc_count = int(os.getenv("DEMO_IOC_COUNT", "15"))
        self.max_iocs = int(os.getenv("MAX_IOCS_TO_FETCH", "50"))
        self.min_confidence = int(os.getenv("ABUSEIPDB_CONFIDENCE_MIN", "80"))

        self.abuseipdb_api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self.hec_url = os.getenv("SPLUNK_HEC_URL", "").strip()
        self.hec_token = os.getenv("SPLUNK_HEC_TOKEN", "").strip()
        self.hec_index = os.getenv("SPLUNK_HEC_INDEX", "threat_intel_staging").strip()
        self.hec_verify_tls = str_to_bool(os.getenv("SPLUNK_HEC_VERIFY_TLS", "false"))

        lookup_path_cfg = os.getenv("LOOKUP_CSV_PATH", "lookups/abuseipdb_for_splunk.csv")
        self.lookup_csv_path = self.project_root / lookup_path_cfg
        self.event_source = os.getenv("EVENT_SOURCE", "threat_intel_api_v2")
        self.event_sourcetype = os.getenv("EVENT_SOURCETYPE", "_json")

        if self._is_placeholder(self.hec_url):
            self.hec_url = ""
        if self._is_placeholder(self.hec_token):
            self.hec_token = ""
        if self._is_placeholder(self.abuseipdb_api_key):
            self.abuseipdb_api_key = ""

        if not self.hec_verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @staticmethod
    def _is_placeholder(value: str) -> bool:
        if not value:
            return True
        normalized = value.strip().upper()
        return normalized.startswith("YOUR_") or normalized == "CHANGEME"

    def fetch_live_abuseipdb_iocs(self) -> List[Dict[str, object]]:
        if not self.abuseipdb_api_key:
            raise ValueError("ABUSEIPDB_API_KEY is missing. Set it in .env.")

        headers = {
            "Accept": "application/json",
            "Key": self.abuseipdb_api_key,
        }
        params = {
            "confidenceMinimum": self.min_confidence,
            "limit": self.max_iocs,
        }

        self.logger.info("Fetching live IOCs from AbuseIPDB blacklist API")
        response = requests.get(
            ABUSEIPDB_BLACKLIST_URL,
            headers=headers,
            params=params,
            timeout=40,
        )
        response.raise_for_status()

        payload = response.json()
        rows = payload.get("data", [])
        fetch_time = iso_utc_now()

        normalized: List[Dict[str, object]] = []
        for row in rows:
            score = int(row.get("abuseConfidenceScore", 0))
            normalized.append(
                {
                    "ip_address": row.get("ipAddress", ""),
                    "category": "AbuseIPDB Blacklist",
                    "confidence_score": score,
                    "country_code": row.get("countryCode", ""),
                    "isp": row.get("isp", ""),
                    "last_reported": row.get("lastReportedAt", ""),
                    "total_reports": int(row.get("totalReports", 0)),
                    "num_distinct_users": int(row.get("numDistinctUsers", 0)),
                    "is_malicious": score >= 70,
                    "source": "abuseipdb",
                    "fetch_time": fetch_time,
                    "risk_level": risk_level(score),
                }
            )

        self.logger.info("Fetched %s live IOCs", len(normalized))
        return normalized

    def generate_demo_iocs(self) -> List[Dict[str, object]]:
        self.logger.info("Generating %s demo IOCs", self.demo_ioc_count)
        categories = [
            "Brute Force",
            "DDoS Attack",
            "Phishing",
            "Malware Distribution",
            "Port Scanning",
            "SQL Injection",
            "Credential Stuffing",
            "XSS",
        ]
        countries = ["US", "CN", "RU", "IN", "DE", "FR", "NL", "JP", "BR", "UK"]
        isps = ["Amazon AWS", "Google Cloud", "Microsoft Azure", "OVH", "Hetzner", "DigitalOcean"]

        fetch_time = iso_utc_now()
        iocs: List[Dict[str, object]] = []
        for _ in range(self.demo_ioc_count):
            score = random.randint(60, 100)
            iocs.append(
                {
                    "ip_address": f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
                    "category": random.choice(categories),
                    "confidence_score": score,
                    "country_code": random.choice(countries),
                    "isp": random.choice(isps),
                    "last_reported": fetch_time,
                    "total_reports": random.randint(5, 500),
                    "num_distinct_users": random.randint(1, 100),
                    "is_malicious": score >= 70,
                    "source": "abuseipdb_demo",
                    "fetch_time": fetch_time,
                    "risk_level": risk_level(score),
                }
            )

        return iocs

    def save_iocs_to_csv(self, iocs: List[Dict[str, object]]) -> Path:
        if not iocs:
            raise ValueError("No IOCs to save")

        self.lookup_csv_path.parent.mkdir(parents=True, exist_ok=True)
        with self.lookup_csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(iocs[0].keys()))
            writer.writeheader()
            writer.writerows(iocs)

        self.logger.info("CSV lookup updated successfully")
        return self.lookup_csv_path

    def send_iocs_to_splunk(self, iocs: List[Dict[str, object]]) -> bool:
        if not self.hec_url or not self.hec_token:
            self.logger.warning("SPLUNK_HEC_URL or SPLUNK_HEC_TOKEN not configured. Skipping HEC send.")
            return False

        headers = {
            "Authorization": f"Splunk {self.hec_token}",
            "Content-Type": "application/json",
        }

        sent = 0
        with requests.Session() as session:
            for ioc in iocs:
                event = {
                    "time": int(datetime.now(tz=timezone.utc).timestamp()),
                    "source": self.event_source,
                    "sourcetype": self.event_sourcetype,
                    "index": self.hec_index,
                    "event": ioc,
                }
                response = session.post(
                    self.hec_url,
                    json=event,
                    headers=headers,
                    verify=self.hec_verify_tls,
                    timeout=20,
                )
                if response.status_code != 200:
                    self.logger.error("HEC send failed: %s | %s", response.status_code, response.text.strip())
                    return False
                sent += 1

        self.logger.info("Successfully sent %s IOC events to Splunk HEC", sent)
        return True

    def run(self) -> int:
        self.logger.info("Starting Threat Intelligence IOC pipeline v2")
        self.logger.info("Mode: %s", "demo" if self.use_demo_data else "live")

        try:
            iocs = self.generate_demo_iocs() if self.use_demo_data else self.fetch_live_abuseipdb_iocs()
            self.save_iocs_to_csv(iocs)
            hec_sent = self.send_iocs_to_splunk(iocs)

            self.logger.info("Run complete | ioc_count=%s | hec_sent=%s", len(iocs), hec_sent)
            if not self.hec_url or not self.hec_token:
                self.logger.info("Next step: configure HEC values in .env and rerun.")
                return 0
            return 0 if hec_sent else 1
        except Exception as exc:
            self.logger.exception("Pipeline failed: %s", exc)
            return 1


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Threat Intelligence IOC pipeline v2")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--demo", action="store_true", help="Force demo IOC mode")
    mode_group.add_argument("--live", action="store_true", help="Force live AbuseIPDB mode")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    pipeline = ThreatIntelPipeline(force_live=args.live, force_demo=args.demo)
    return pipeline.run()


if __name__ == "__main__":
    sys.exit(main())
