# SIEM Engine - Quick Start Guide

## Installation

```bash
# Install dependencies
pip install -r requirements.txt
```

## Basic Usage

```bash
# Test with sample logs
python siem_engine.py sample_logs/sample_auth.log

# Analyze real SSH logs
python siem_engine.py /var/log/auth.log

# With custom config
python siem_engine.py /var/log/auth.log --config config.yaml

# Save alerts to JSON
python siem_engine.py /var/log/auth.log --output-json alerts.json

# Verbose debugging
python siem_engine.py /var/log/auth.log --verbose
```

## Expected Output from Sample Logs

The sample logs will generate **7 alerts**:

1. **3 Brute Force Attacks** (HIGH)
   - 203.0.113.42 (6 attempts)
   - 185.220.101.50 (7 attempts)
   - 104.200.131.20 (8 attempts)

2. **2 Username Enumeration** (MEDIUM)
   - 198.51.100.23 (4 invalid users)
   - 203.0.113.99 (4 invalid users)

3. **2 Successful After Brute Force** (CRITICAL)
   - alice@10.0.0.50 (4 failed → success)
   - Detected from log patterns

## Configuration

Edit `config.yaml` to customize:

```yaml
detection_rules:
  - type: BruteForceDetection
    rule_id: ssh_brute_force_001
    rule_name: SSH Brute Force Detection
    enabled: true
    config:
      threshold: 5              # Adjust sensitivity
      time_window: 300          # 5 minutes
      severity: HIGH
```

## Key Features

- **Streaming Architecture**: Handles GB-sized log files
- **O(n*r) Complexity**: Linear time in events and rules
- **Memory Efficient**: ~10-50 MB typical usage
- **MITRE ATT&CK Mapped**: All alerts include technique IDs
- **Configurable Rules**: YAML-based rule configuration
- **Multiple Outputs**: Console, file, and JSON formats

## Common Commands

```bash
# Generate default config
python siem_engine.py --generate-config

# Help
python siem_engine.py --help

# Version
python siem_engine.py --version
```

## Alert Severity Levels

- **CRITICAL**: Successful compromise (e.g., login after brute force)
- **HIGH**: Active attack in progress (e.g., brute force)
- **MEDIUM**: Reconnaissance activity (e.g., user enumeration)
- **LOW**: Suspicious but low-impact activity
- **INFO**: Informational alerts

## Statistics Output

After processing, you'll see:

```
Parser Statistics:
  Total lines processed: 52
  Events parsed: 52
  Parse errors: 0
  Malformed lines: 0

Detection Statistics:
  Events processed: 52
  Alerts generated: 7
  Rules loaded: 3

Alert Statistics:
  Alerts written: 7
  Write errors: 0
```

## Troubleshooting

**Permission Denied**:
```bash
sudo chmod +r /var/log/auth.log
# or
sudo usermod -a -G adm $USER
```

**No Alerts**:
- Check log format matches SSH logs
- Lower threshold in config.yaml
- Use --verbose for debug info

**Memory Issues**:
- Reduce time_window in config
- Process logs in batches
- Use shorter time windows

## Documentation

- `README.md` - Complete documentation
- `COMPLEXITY_ANALYSIS.md` - Performance analysis
- `EDGE_CASES.md` - Edge cases and testing
- `config.yaml` - Configuration reference

## Example Test Run

```bash
$ python siem_engine.py sample_logs/sample_auth.log

================================================================================
[HIGH] SSH Brute Force Detection
================================================================================
Rule ID: ssh_brute_force_001
Timestamp: 2026-01-09T08:28:08.268200

Description:
  Brute-force attack detected: 5 failed login attempts from 203.0.113.42

MITRE ATT&CK:
  Technique: T1110 - Brute Force
  Tactic: Credential Access
  Subtechnique: T1110.001 - Password Guessing

Evidence (5 events):
  1. 2026-01-09T08:16:45 - login_failed - User: root - IP: 203.0.113.42
  2. 2026-01-09T08:16:50 - login_failed - User: root - IP: 203.0.113.42
  ...

Analysis Complete: 52 events processed, 7 alerts generated
```

## Next Steps

1. Test with sample logs to understand output
2. Configure rules for your environment
3. Analyze real authentication logs
4. Integrate with your security workflow
5. Customize detection rules as needed

For detailed information, see README.md
