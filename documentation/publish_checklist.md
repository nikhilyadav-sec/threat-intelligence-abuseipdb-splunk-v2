# Publish Checklist (GitHub + LinkedIn)

## Security Checks

- [ ] `.env` is not committed.
- [ ] No API keys or tokens appear in tracked files.
- [ ] Any previously exposed credentials are rotated.
- [ ] Only `.env.example` contains placeholders.

## Technical Checks

- [ ] `setup_project.bat` runs successfully on clean environment.
- [ ] `run_update.bat --demo` succeeds.
- [ ] `run_update.bat --live` succeeds.
- [ ] Logs are generated in `logs/`.
- [ ] CSV lookup is generated in `lookups/`.
- [ ] Unit tests pass:
  - `python -m unittest tests\\test_risk_level.py`

## Splunk Evidence Checks

- [ ] Ingestion query works:
  - `index=threat_intel_staging_v2 source=threat_intel_api_v2`
- [ ] Dashboard has core panels (trend, risk, country, top IPs).
- [ ] At least one alert is configured and tested.
- [ ] Screenshots captured:
  - pipeline run output
  - ingestion results
  - dashboard panels
  - alert configuration/trigger

## GitHub Readiness

- [ ] README clearly explains architecture, setup, and usage.
- [ ] Documentation files are present in `documentation/`.
- [ ] Commit history is clean and meaningful.
- [ ] Repository name and description are professional.

## LinkedIn Post Assets

- [ ] 1 short intro paragraph (problem, approach, result).
- [ ] 3-5 screenshots.
- [ ] 3-5 technical bullets (Python, Splunk HEC, AbuseIPDB, SOC use-case).
- [ ] GitHub repository link.

