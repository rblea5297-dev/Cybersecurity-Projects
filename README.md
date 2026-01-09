# Cybersecurity Projects Portfolio

**Author**: Richard Blea
**Institution**: University of Colorado Denver - Computer Science
**Focus**: Cloud Security, Threat Detection, Security Automation

A collection of practical cybersecurity tools demonstrating hands-on security engineering skills, from cloud security auditing to threat detection and incident response.

---

## 📂 Projects

### 1. [AWS S3 Security Scanner](#aws-s3-security-scanner-1)
**Cloud Security | AWS | Python | Security Auditing**

Automated security auditing tool for AWS S3 buckets that identifies misconfigurations and generates compliance reports.

### 2. [SIEM Engine](#siem-engine-1)
**Threat Detection | Log Analysis | MITRE ATT&CK | Python**

Lightweight log analysis and threat detection system with real-time SSH attack detection and MITRE ATT&CK mapping.

---

## AWS S3 Security Scanner

### Overview

An automated AWS S3 misconfiguration scanner I built to identify security risks in cloud storage before attackers can exploit them. This tool demonstrates my understanding of cloud security, AWS SDK usage, and security automation.

**Why I Built This**: S3 bucket misconfigurations consistently rank among the top cloud security issues, leading to major data breaches like Capital One (2019) and Twitch (2021). This scanner helps organizations proactively identify and remediate these risks.

### Key Features

- 🔍 **7 Comprehensive Security Checks**
  - Public access detection (Block Public Access, ACLs, policies)
  - Encryption configuration (AES256, KMS)
  - Data protection (versioning, MFA Delete)
  - Audit capabilities (server access logging)
  - Disaster recovery (replication, lifecycle)

- ⚡ **High Performance**
  - Concurrent bucket scanning (10-20 workers)
  - Connection pooling and client caching
  - Processes 100+ buckets in under 2 minutes
  - Tested with 1000+ bucket environments

- 📊 **Multiple Report Formats**
  - JSON for SIEM integration
  - CSV for spreadsheet analysis
  - HTML with interactive dashboards
  - Console summary with statistics

- 🔄 **Production-Ready**
  - Exponential backoff retry logic
  - AWS API rate limit handling
  - Graceful degradation on errors
  - Comprehensive error messages

### Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Scan all S3 buckets
python s3_scanner.py

# Generate HTML report (issues only)
python s3_scanner.py --html-report report.html --no-passed

# Scan specific buckets with custom concurrency
python s3_scanner.py --bucket my-data --bucket my-logs --max-workers 20
```

### Example Output

```
================================================================================
S3 SECURITY SCAN SUMMARY
================================================================================
Account ID: 123456789012
Total Buckets Scanned: 47
Successful Scans: 45
Partial Scans: 2
Failed Scans: 0

Buckets with Issues: 23

Findings by Severity:
  CRITICAL: 8   (Public access, missing encryption)
  HIGH:     15  (No versioning, encryption with AES256 only)
  MEDIUM:   12  (Missing logging, no MFA Delete)
  LOW:      5   (No replication configured)
  INFO:     120 (Passed checks)
================================================================================
```

### Skills Demonstrated

- **Cloud Security**: AWS S3 security best practices, IAM permissions, encryption
- **Python Development**: Object-oriented design, concurrent programming, error handling
- **AWS SDK**: boto3 client management, credential handling, multi-region support
- **DevSecOps**: Automated security scanning, CI/CD integration, compliance reporting
- **Performance Optimization**: Thread pooling, connection caching, rate limiting

### Use Cases

- **Security Auditing**: Continuous monitoring for misconfigurations
- **Compliance**: PCI-DSS, HIPAA, SOC 2 reporting
- **CI/CD Integration**: Automated security checks in pipelines
- **Incident Response**: Quick assessment after security events

**[Full Documentation →](s3_security_scanner/README.md)**
**[Complexity Analysis →](s3_security_scanner/COMPLEXITY_ANALYSIS.md)**

---

## SIEM Engine

### Overview

A lightweight, high-performance SIEM log ingestion and detection engine that analyzes SSH authentication logs and raises security alerts with MITRE ATT&CK mapping.

### Core Capabilities

- **SSH Log Parsing**: Parse and normalize SSH authentication logs from common formats (auth.log, secure)
- **Real-time Detection**: Apply configurable detection rules to identify security threats
- **MITRE ATT&CK Mapping**: All alerts mapped to MITRE ATT&CK framework techniques
- **Multiple Output Formats**: Console (colored), plain text file, and JSON
- **Streaming Architecture**: Memory-efficient processing of large log files
- **Configurable Rules**: YAML-based rule configuration with flexible thresholds

### Detection Rules

#### 1. SSH Brute Force Detection
Detects brute-force authentication attacks based on failed login attempts.

- **MITRE ATT&CK**: T1110 (Brute Force) - T1110.001 (Password Guessing)
- **Trigger**: Multiple failed login attempts from the same IP within time window
- **Default Threshold**: 5 failed attempts in 5 minutes
- **Severity**: HIGH

#### 2. Username Enumeration Detection
Detects attempts to enumerate valid usernames on the system.

- **MITRE ATT&CK**: T1087 (Account Discovery) - T1087.001 (Local Account)
- **Trigger**: Multiple invalid user login attempts from the same IP
- **Default Threshold**: 3 invalid users in 5 minutes
- **Severity**: MEDIUM

#### 3. Successful Login After Brute Force
Detects successful authentication following multiple failed attempts.

- **MITRE ATT&CK**: T1110 (Brute Force) - T1110.001 (Password Guessing)
- **Trigger**: Successful login after threshold of failed attempts
- **Default Threshold**: 3+ failed attempts followed by success in 10 minutes
- **Severity**: CRITICAL

### Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Generate default configuration
python siem_engine.py --generate-config

# Analyze SSH logs
python siem_engine.py /var/log/auth.log

# Save alerts to JSON
python siem_engine.py /var/log/auth.log --output-json alerts.json
```

### Architecture

```
┌─────────────────┐
│   Log Files     │
│  (auth.log)     │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  SSH Parser     │  Streaming parser - O(1) per event
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Detection Engine│  Rule engine - O(r) per event
│  - Brute Force  │
│  - User Enum    │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Alert Manager   │  Multi-output - O(h) per alert
│  - Console      │
│  - File/JSON    │
└─────────────────┘
```

### Performance

- **Memory Usage**: ~50-100 MB for millions of events
- **Throughput**: 10,000-50,000 events/second
- **Streaming**: Processes 10+ GB log files without memory issues

### Skills Demonstrated

- **Threat Detection**: Pattern recognition, behavioral analysis
- **MITRE ATT&CK**: Framework mapping and technique identification
- **Python**: Streaming data processing, regex parsing
- **Performance**: O(1) operations, sliding windows, memory optimization
- **System Design**: Modular architecture, extensible design

**[Detailed Documentation - See sections below](#installation)**

---

## Installation

### Prerequisites
- Python 3.8 or higher
- pip package manager
- AWS credentials (for S3 Scanner)

### Setup

```bash
# Clone repository
cd Cybersecurity-Projects

# Install dependencies
pip install -r requirements.txt

# Verify installations
python s3_scanner.py --help
python siem_engine.py --help
```

---

## Skills & Technologies

### Languages
- Python 3.8+ (Type hints, async/await, OOP)

### Cloud & DevOps
- AWS (S3, IAM, boto3 SDK)
- CI/CD (GitHub Actions integration examples)
- Infrastructure as Code concepts

### Security
- Cloud security (AWS S3 hardening)
- Threat detection and analysis
- MITRE ATT&CK framework
- Log analysis and correlation
- Security automation

### Software Engineering
- Object-oriented design
- Concurrent programming
- Error handling and retry logic
- Performance optimization
- Testing and documentation

---

## Contact

**Richard Blea**
Computer Science Student
University of Colorado Denver

This portfolio demonstrates practical cybersecurity skills through real-world security tools and automation projects.

**GitHub**: https://github.com/rblea5297/Cybersecurity-Projects
**LinkedIn**: https://linkedin.com/in/richardblea

---

## License

These projects are provided for educational and security research purposes.

---

**Last Updated**: January 2026
**Version**: 1.0.0

---

# SIEM Engine - Detailed Documentation

The following sections provide detailed documentation for the SIEM Engine component.

## Configuration

### Configuration File Structure

The configuration file (`config.yaml`) defines detection rules, output settings, and logging:

```yaml
detection_rules:
  - type: BruteForceDetection
    rule_id: ssh_brute_force_001
    rule_name: SSH Brute Force Detection
    enabled: true
    config:
      threshold: 5              # Failed attempts to trigger
      time_window: 300          # Time window in seconds
      severity: HIGH            # CRITICAL, HIGH, MEDIUM, LOW, INFO

output:
  console:
    enabled: true
    use_colors: true
  file:
    enabled: false
    path: alerts.txt
  json:
    enabled: false
    path: alerts.json

logging:
  level: INFO                   # DEBUG, INFO, WARNING, ERROR, CRITICAL
  format: "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
  file: null                    # Log file path (null = console only)

parser:
  year: null                    # Year for timestamps (null = current year)
```

## Usage Examples

### Basic Usage

Analyze SSH authentication logs with default configuration:
```bash
python siem_engine.py /var/log/auth.log
```

### Custom Configuration

Use a custom configuration file:
```bash
python siem_engine.py /var/log/auth.log --config custom_config.yaml
```

### Output Options

**Save alerts to text file:**
```bash
python siem_engine.py /var/log/auth.log --output-file alerts.txt
```

**Save alerts to JSON:**
```bash
python siem_engine.py /var/log/auth.log --output-json alerts.json
```

### Real-time Monitoring

Monitor logs in real-time using `tail`:
```bash
tail -f /var/log/auth.log | python siem_engine.py /dev/stdin
```

## Performance Analysis

### Time Complexity

| Component | Complexity | Description |
|-----------|------------|-------------|
| Log Parsing | O(1) per line | Constant time regex matching |
| Event Processing | O(r) per event | r = number of active rules |
| Brute Force Detection | O(1) per event | Sliding window with deque |
| Overall Pipeline | O(n * r) | n = events, r = rules |

### Space Complexity

| Component | Complexity | Description |
|-----------|------------|-------------|
| Parser | O(1) | No state maintained |
| Detection Rules | O(k) | k = unique IPs in time window |
| Alert Manager | O(1) | Streaming output |
| Overall | O(k * r) | k = IPs, r = rules |

## Extending the Engine

### Adding a New Detection Rule

Create a new class inheriting from `DetectionRule`:

```python
from siem_engine.detectors.detection_engine import DetectionRule, DetectionAlert

class CustomRule(DetectionRule):
    def __init__(self, rule_id: str, rule_name: str, config: dict):
        super().__init__(rule_id, rule_name, config)
        self.threshold = config.get('threshold', 5)

    def process_event(self, event: SSHEvent) -> Optional[DetectionAlert]:
        # Implement detection logic
        pass

    def reset_state(self):
        # Reset rule state
        pass
```

Register in `detection_engine.py` and add to configuration.

## References

- **MITRE ATT&CK**: https://attack.mitre.org/
- **SSH Security**: https://www.ssh.com/academy/ssh/security
- **NIST Cybersecurity Framework**: https://www.nist.gov/cyberframework
