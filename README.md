# SOC Log Analyzer

A beginner-friendly Python project that parses Linux-style authentication logs and flags repeated failed SSH login attempts.

## Features
- Reads a local `auth.log` text file.
- Extracts source IP addresses from failed SSH login lines.
- Counts failures by IP.
- Flags IPs that meet a configurable threshold.
- Writes a CSV summary.

## Run
```bash
python soc_log_analyzer.py sample_auth.log --threshold 3
```

No third-party packages are required.

## Sample output
The included sample log contains fictional IP addresses and accounts. The tool should flag the source IP that exceeds the selected threshold.

## Limitations
This is a learning/demo parser, not a production SIEM. Log formats vary. Validate findings with additional evidence before treating an alert as an incident.

## Safe use
Use only logs from systems you own or are authorized to investigate. Sample data is synthetic.
