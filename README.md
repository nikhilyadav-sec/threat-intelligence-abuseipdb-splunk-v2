# Threat Intelligence Project v2 (AbuseIPDB + Splunk)

Portfolio project to ingest threat intelligence IOCs from AbuseIPDB, enrich data in Splunk, and monitor risk with dashboards and alerts.

## What This Project Does

- Pulls IOC data from AbuseIPDB blacklist API (`--live`) or generates demo IOC data (`--demo`).
- Normalizes IOC records into a consistent schema.
- Sends events to Splunk HTTP Event Collector (HEC).
- Writes IOC CSV output for lookup-based enrichment.
- Produces timestamped logs for each run.

## Architecture

1. `scripts/ioc_pipeline.py` fetches + normalizes IOC data.
2. Events are sent to `SPLUNK_HEC_URL` with token auth.
3. Events are indexed into `SPLUNK_HEC_INDEX` (recommended: `threat_intel_staging_v2`).
4. `lookups/abuseipdb_for_splunk.csv` is updated for lookup use-cases.

## Repository Layout

- `scripts/ioc_pipeline.py`: main ingestion pipeline
- `scripts/risk.py`: risk level utility
- `scripts/requirements.txt`: pinned Python dependencies
- `tests/test_risk_level.py`: unit test
- `.env.example`: safe configuration template
- `setup_project.bat`: environment bootstrap
- `run_update.bat`: one-off execution
- `schedule_update.bat`: scheduler-friendly execution
- `documentation/`: runbooks and publish docs

## Quick Start

1. Run setup:
```bat
setup_project.bat
```
2. Create `.env` from `.env.example` (auto-created by setup if missing).
3. Fill real values (`ABUSEIPDB_API_KEY`, `SPLUNK_HEC_TOKEN`, `SPLUNK_HEC_INDEX`).
4. Test pipeline:
```bat
run_update.bat --demo
run_update.bat --live
```

## Core Config (`.env`)

- `SPLUNK_HEC_URL`: usually `https://localhost:8088/services/collector`
- `SPLUNK_HEC_TOKEN`: HEC token value from Splunk
- `SPLUNK_HEC_INDEX`: recommended `threat_intel_staging_v2`
- `SPLUNK_HEC_VERIFY_TLS`: `false` for local self-signed certs
- `ABUSEIPDB_API_KEY`: AbuseIPDB key
- `ABUSEIPDB_CONFIDENCE_MIN`: default `80`
- `MAX_IOCS_TO_FETCH`: default `50`
- `EVENT_SOURCE`: recommended `threat_intel_api_v2`
- `EVENT_SOURCETYPE`: `_json`

## Output Schema

- `ip_address`
- `category`
- `confidence_score`
- `country_code`
- `isp`
- `last_reported`
- `total_reports`
- `num_distinct_users`
- `is_malicious`
- `source`
- `fetch_time`
- `risk_level`

## Splunk Validation Queries

```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2
```

```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2 | stats count by risk_level
```

```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2 | top country_code
```

## Pre-Publish Validation

Run:
```bat
python scripts\prepublish_check.py
```

## Security Notes

- Never commit `.env` or real credentials.
- Rotate any key/token that was previously exposed.
- Keep only `.env.example` and `configs/api_keys.conf.example` in Git.

## Documentation

- `documentation/recruiter_demo_runbook.md`
- `documentation/splunk_dashboard_alert_guide.md`
- `documentation/publish_checklist.md`
- `documentation/evidence_capture_template.md`
- `documentation/github_linkedin_post_draft.md`
