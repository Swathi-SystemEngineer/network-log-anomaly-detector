# Network Log Anomaly Detector

A Python CLI that reviews fictional network and VPN events, groups repeated failures by source IP, and flags patterns commonly seen during Level 1/2 troubleshooting.

## Checks

- Repeated failed logins from one source
- DNS resolution errors
- VPN disconnect bursts
- High-severity events

## Run

```powershell
python analyze_logs.py sample_logs.csv
```

Only the Python standard library is required. The included data is synthetic and safe to publish.
