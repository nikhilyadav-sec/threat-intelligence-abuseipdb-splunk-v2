# Evidence Capture Template

Use this list while taking final screenshots.

## Required Screenshots

1. Pipeline live run in terminal
   - Command: `run_update.bat --live`
   - Capture success lines (fetched + sent counts)

2. Raw ingestion proof in Splunk
   - Query: `index=threat_intel_staging_v2 source=threat_intel_api_v2`
   - Show event count and fields

3. Dashboard overview
   - Full dashboard page with all main panels visible

4. Alert configuration
   - Alert SPL + schedule + trigger condition

5. Alert result (optional but recommended)
   - Trigger history or search result showing threshold hit

## File Naming Convention

- `01_pipeline_live_run.png`
- `02_splunk_ingestion.png`
- `03_dashboard_overview.png`
- `04_alert_configuration.png`
- `05_alert_trigger_result.png`

## Storage Path

Create folder: `documentation/screenshots/`

