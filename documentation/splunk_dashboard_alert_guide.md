# Splunk Dashboard and Alert Guide

## Dashboard Metadata

- Title: `Threat Intelligence Monitoring v2`
- Type: `Dashboard Studio (Grid)`
- Default time range: `Last 24 hours`
- Index: `threat_intel_staging_v2`
- Source: `threat_intel_api_v2`

## Recommended Panels

1. Total IOCs (Single Value)
```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2
| stats count as total_iocs
```

2. Critical IOCs (Single Value)
```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2 risk_level=CRITICAL
| stats count as critical_iocs
```

3. Unique Malicious IPs (Single Value)
```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2 is_malicious=true
| stats dc(ip_address) as unique_malicious_ips
```

4. IOC Volume Trend by Risk (Line/Area)
```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2
| timechart span=15m count by risk_level
```

5. Risk Distribution (Pie)
```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2
| stats count by risk_level
| sort - count
```

6. Top Source Countries (Bar)
```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2
| top limit=10 country_code
```

7. Top Risky IPs (Table)
```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2
| stats max(confidence_score) as max_score values(country_code) as country values(risk_level) as risk by ip_address
| sort - max_score
| head 15
```

## Alert Rule (Recommended)

Query:
```spl
index=threat_intel_staging_v2 source=threat_intel_api_v2 risk_level=CRITICAL
| stats count as critical_hits
| where critical_hits >= 20
```

Settings:
- Schedule: Every 15 minutes
- Time range: Last 15 minutes
- Trigger: If number of results > 0

## Visual Style Recommendation

- `CRITICAL`: red
- `HIGH`: orange
- `MEDIUM`: yellow
- `LOW`: green

