# Recruiter Demo Runbook (2-3 Minutes)

## Goal

Demonstrate a working threat intelligence ingestion pipeline that pulls IOC data from AbuseIPDB and operationalizes it in Splunk for monitoring and alerting.

## Demo Story

1. Problem statement:
   - SOC teams need timely external threat intel to enrich detections.
2. Solution summary:
   - Python pipeline fetches IOCs, normalizes fields, pushes to Splunk HEC, and writes lookup CSV.
3. Outcome:
   - Analysts get risk-segmented dashboards and alerting from near real-time IOC feeds.

## Live Demo Flow

1. Show project structure quickly.
2. Run pipeline:
   - `run_update.bat --live`
3. Show successful log line:
   - `Successfully sent <N> IOC events to Splunk HEC`
4. In Splunk, run:
   - `index=threat_intel_staging_v2 source=threat_intel_api_v2`
5. Open dashboard and explain:
   - IOC volume trend
   - risk distribution
   - top countries and top risky IPs
6. Show one alert rule and mention trigger criteria.

## Interview Talking Points

- Data engineering:
  - Built consistent IOC schema for dashboard/search reliability.
- Security:
  - Removed hardcoded secrets and moved to environment-based config.
- Reliability:
  - Added logging, demo/live mode, and validation queries.
- SOC relevance:
  - Risk levels and IOC summaries support triage prioritization.

## Final Statement

"This project simulates practical SOC intelligence operations: ingest external intel, operationalize in SIEM, monitor trends, and alert on high-risk indicators."

