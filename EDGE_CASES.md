# SIEM Engine - Edge Cases and Testing Guide

This document outlines potential edge cases, how they are handled, and test scenarios to validate the SIEM Engine.

## Edge Cases Handled

### 1. Log Parsing Edge Cases

#### 1.1 Empty Log File

**Scenario**: Log file exists but contains no data

**Expected Behavior**:
- Parser completes successfully
- Reports 0 events processed
- No alerts generated
- No errors raised

**Test**:
```bash
touch empty.log
python siem_engine.py empty.log
```

**Output**:
```
Total lines processed: 0
Events parsed: 0
Alerts generated: 0
```

#### 1.2 Malformed Log Lines

**Scenario**: Lines that don't match SSH log format

**Examples**:
```
This is not a log line
Jan 9 incomplete
Random text 123456
```

**Expected Behavior**:
- Lines skipped with debug log message
- Counter incremented: `malformed_lines`
- Processing continues with next line
- No crash or error

**Handling Code**:
```python
base_match = re.match(self.BASE_PATTERN, line)
if not base_match:
    logger.debug(f"Line doesn't match base pattern: {line[:100]}")
    self.stats['malformed_lines'] += 1
    return None
```

#### 1.3 Incomplete Log Lines

**Scenario**: Log line cut off mid-way (file corruption, streaming)

**Examples**:
```
Jan  9 08:15:23 webserver sshd[12345]: Accepted password for
Jan  9 08:16:45 webserver sshd[12346]: Failed
```

**Expected Behavior**:
- Matches base pattern if possible
- Fails specific pattern matching
- Creates event with `EventType.UNKNOWN`
- Available fields populated, others set to None

#### 1.4 Unicode and Special Characters

**Scenario**: Log lines with non-ASCII characters

**Examples**:
```
Jan  9 08:15:23 webserver sshd[12345]: Failed password for user™ from 192.168.1.1 port 22 ssh2
Jan  9 08:16:45 webserver sshd[12346]: Invalid user 用户 from 10.0.0.1 port 22
```

**Expected Behavior**:
- UTF-8 encoding with replacement for invalid bytes
- Parsing continues normally
- Unicode characters preserved in event data

**Implementation**:
```python
with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
    # errors='replace' handles invalid UTF-8 bytes
```

#### 1.5 Very Long Log Lines

**Scenario**: Log lines exceeding normal length (> 10 KB)

**Cause**: Attack attempt, log injection, malformed data

**Expected Behavior**:
- Line is processed but may be slow
- Regex may timeout on pathological cases
- Line is truncated in output (first 100 chars)
- No memory overflow

**Potential Issue**: Regex catastrophic backtracking

**Mitigation**:
- Use non-backtracking patterns where possible
- Consider adding line length limit

#### 1.6 Missing Timestamp Year

**Scenario**: SSH logs typically don't include year

**Example**: `Jan  9 08:15:23` (no year)

**Expected Behavior**:
- Parser adds current year automatically
- Can be configured via `parser.year` in config
- Handles year boundaries correctly

**Edge Case**: Processing December logs in January
- Solution: Configure explicit year in config

#### 1.7 Invalid Timestamp Format

**Scenario**: Timestamp doesn't match expected format

**Examples**:
```
99  9 08:15:23 webserver sshd[12345]: ...
Jan 99 08:15:23 webserver sshd[12345]: ...
Jan  9 99:99:99 webserver sshd[12345]: ...
```

**Expected Behavior**:
- `datetime.strptime()` raises ValueError
- Caught and logged as warning
- Falls back to current timestamp
- Processing continues

**Code**:
```python
try:
    dt = datetime.strptime(f"{self.year} {timestamp_str}", "%Y %b %d %H:%M:%S")
    return dt.isoformat()
except ValueError as e:
    logger.warning(f"Failed to parse timestamp '{timestamp_str}': {e}")
    return datetime.now().isoformat()
```

#### 1.8 Missing Required Fields

**Scenario**: Events missing source IP, username, etc.

**Examples**:
```
Jan  9 08:15:23 webserver sshd[12345]: Failed password for from port 22 ssh2
Jan  9 08:16:45 webserver sshd[12346]: Invalid user from 192.168.1.1
```

**Expected Behavior**:
- Event created with available fields
- Missing fields set to `None`
- Detection rules check for `None` before processing

**Detection Rule Guard**:
```python
if not event.source_ip:
    return None  # Can't process without IP
```

### 2. Detection Engine Edge Cases

#### 2.1 No Events Match Detection Criteria

**Scenario**: All events are legitimate, no attacks detected

**Expected Behavior**:
- No alerts generated
- Statistics show 0 alerts
- Processing completes successfully

#### 2.2 Every Event Triggers Alert

**Scenario**: Misconfigured rule with threshold=1

**Expected Behavior**:
- Alert generated for each matching event
- No crash or performance degradation
- High alert count in statistics

**Performance Impact**:
- Alert writing becomes bottleneck
- Recommendation: Use alert rate limiting (future feature)

#### 2.3 Same IP Repeatedly Triggering

**Scenario**: Sustained attack from single IP over hours

**Expected Behavior**:
- Initial alert generated
- Subsequent attempts tracked but not re-alerted within time window
- New alert after time window expires

**Anti-Spam Logic**:
```python
if source_ip in self.alerted_ips:
    last_alert = self.alerted_ips[source_ip]
    if event_time - last_alert < self.time_window:
        return None  # Don't re-alert
```

#### 2.4 Attack Exactly at Threshold

**Scenario**: Exactly threshold failed attempts (e.g., exactly 5)

**Expected Behavior**:
- Alert triggered on 5th attempt
- Threshold is inclusive: `>=` not `>`

**Code**:
```python
if attempt_count >= self.threshold:  # Inclusive
    # Generate alert
```

#### 2.5 Attack Just Below Threshold

**Scenario**: 4 failed attempts with threshold=5

**Expected Behavior**:
- No alert generated
- State maintained in case 5th attempt arrives
- Old attempts expire after time window

#### 2.6 Events Out of Chronological Order

**Scenario**: Log lines not in perfect timestamp order

**Cause**: Multi-threaded SSH daemon, log buffering

**Example**:
```
Jan  9 08:15:23 ...
Jan  9 08:15:25 ...
Jan  9 08:15:20 ...  # Out of order
```

**Impact**:
- Sliding window may not work perfectly
- Event with older timestamp might not be removed correctly

**Mitigation**:
- Assume logs are mostly ordered (true for syslog)
- Small time skew (< 1 second) has minimal impact
- For seriously out-of-order logs, consider pre-sorting

#### 2.7 Time Window Boundary Conditions

**Scenario**: Events exactly at time window boundary

**Example**:
- Time window: 300 seconds (5 minutes)
- Event 1: 08:15:00
- Event 2: 08:20:00 (exactly 5 minutes later)
- Cutoff: 08:15:00

**Expected Behavior**:
- Event at exactly cutoff time: included or excluded?
- Implementation uses `<` (strict), so exactly 5 min = excluded

**Code**:
```python
cutoff_time = event_time - self.time_window
while self.failed_attempts[source_ip] and \
      self.failed_attempts[source_ip][0][0] < cutoff_time:
    # Removes events with time < cutoff
    # Events at exactly cutoff are kept
```

#### 2.8 State Growth with Many Unique IPs

**Scenario**: 100,000+ unique IPs (DDoS, large network)

**Expected Behavior**:
- Memory grows: O(k) where k = unique IPs
- Each IP: ~1-5 KB of state
- Total: 100,000 * 5 KB = ~500 MB

**Potential Issue**: Out of memory on very large scale

**Mitigation**:
- Monitor memory usage
- Add IP limit with LRU eviction (future enhancement)
- Pre-filter known-bad IPs before SIEM processing

#### 2.9 Multiple Rules Triggering on Same Event

**Scenario**: Event matches multiple detection rules

**Example**: Failed login to invalid user
- Triggers: InvalidUserEnumeration
- Also contributes to: BruteForceDetection

**Expected Behavior**:
- Both rules process the event independently
- May generate multiple alerts for same event
- This is correct behavior (different threat perspectives)

#### 2.10 Rule Disabled After State Built

**Scenario**: Rule disabled via config after processing some events

**Expected Behavior**:
- State is preserved but rule not called
- If re-enabled, state still available

**Recommendation**: Restart engine after config changes

### 3. Alert Output Edge Cases

#### 3.1 No Output Handlers Configured

**Scenario**: All outputs disabled in config

**Expected Behavior**:
- Alerts generated but not written anywhere
- Processing completes normally
- Warning logged

#### 3.2 Output File Permission Denied

**Scenario**: Can't write to output file

**Expected Behavior**:
- Exception caught and logged
- `write_errors` counter incremented
- Processing continues for other outputs

**Code**:
```python
for output in self.outputs:
    try:
        output.write_alert(alert)
    except Exception as e:
        logger.error(f"Error writing alert: {e}")
        self.stats['write_errors'] += 1
```

#### 3.3 Disk Full During Output

**Scenario**: Disk space exhausted while writing alerts

**Expected Behavior**:
- `IOError` or `OSError` raised
- Caught by alert manager
- Error logged, processing continues

#### 3.4 Very Large Alert Evidence

**Scenario**: Alert with 1000+ evidence events

**Cause**: Very high threshold or long time window

**Expected Behavior**:
- JSON output: All evidence included (may be very large)
- Console output: Limited to first 5-10 events
- File output: Limited to first 10 events

**Memory Impact**: Alert object may be several MB

### 4. Configuration Edge Cases

#### 4.1 Missing Configuration File

**Scenario**: Config file doesn't exist

**Expected Behavior**:
- Falls back to default configuration
- Logs info message
- Processing continues with defaults

#### 4.2 Invalid YAML Syntax

**Scenario**: Config file has syntax errors

**Expected Behavior**:
- `yaml.YAMLError` raised
- Wrapped in `ConfigurationError`
- Program exits with error message

#### 4.3 Invalid Configuration Values

**Scenario**: Threshold = -5, time_window = 0, severity = "INVALID"

**Expected Behavior**:
- Validation catches invalid values
- `ConfigurationError` raised with helpful message
- Program exits before processing

#### 4.4 Missing Required Fields

**Scenario**: Rule without `rule_id` or `type`

**Expected Behavior**:
- Validation fails
- `ConfigurationError` raised
- Program exits

### 5. System Edge Cases

#### 5.1 File Doesn't Exist

**Scenario**: Log file path doesn't exist

**Expected Behavior**:
- `FileNotFoundError` raised
- Caught and logged
- Program exits with error code

#### 5.2 Permission Denied Reading Log

**Scenario**: User lacks permission to read log file

**Expected Behavior**:
- `PermissionError` raised
- Caught and logged
- Program exits with error code

**Solution**:
```bash
sudo chmod +r /var/log/auth.log
# or
sudo usermod -a -G adm $USER
```

#### 5.3 Log File Deleted During Processing

**Scenario**: File deleted or rotated while being read

**Expected Behavior**:
- File handle remains valid (Unix behavior)
- Reading continues until EOF
- No error

#### 5.4 Out of Memory

**Scenario**: System runs out of memory during processing

**Cause**: Too many unique IPs, too long time windows

**Expected Behavior**:
- Python raises `MemoryError`
- Program crashes (unavoidable)

**Mitigation**:
- Use shorter time windows
- Process logs in batches
- Add memory monitoring

## Test Scenarios

### Test 1: Normal Operation

**Input**: `sample_logs/sample_auth.log`

**Expected Alerts**:
1. Brute Force from 203.0.113.42 (6 failed attempts)
2. Username Enumeration from 198.51.100.23 (4 invalid users)
3. Successful Login After Brute Force - alice@10.0.0.50 (4 failed then success)
4. Brute Force from 185.220.101.50 (7 failed attempts)
5. Username Enumeration from 203.0.113.99 (4 invalid users)
6. Brute Force from 104.200.131.20 (8 failed attempts)

**Run**:
```bash
python siem_engine.py sample_logs/sample_auth.log
```

### Test 2: Empty Log File

**Setup**:
```bash
touch test_empty.log
```

**Expected**:
- Total lines: 0
- Events parsed: 0
- Alerts: 0
- No errors

**Run**:
```bash
python siem_engine.py test_empty.log
```

### Test 3: Malformed Logs

**Create Test File**:
```bash
cat > test_malformed.log << EOF
This is not a log line
Random text
Jan  9 08:15:23 webserver sshd[12345]: Failed password for root from 192.168.1.1 port 22 ssh2
Garbage data here
Jan  9 08:15:24 webserver sshd[12346]: Failed password for root from 192.168.1.1 port 23 ssh2
EOF
```

**Expected**:
- Total lines: 5
- Events parsed: 2
- Malformed lines: 3
- No crash

**Run**:
```bash
python siem_engine.py test_malformed.log
```

### Test 4: Threshold Boundary

**Create Test File** (exactly 5 failed attempts):
```bash
cat > test_threshold.log << EOF
Jan  9 08:15:23 webserver sshd[1]: Failed password for root from 192.168.1.1 port 22 ssh2
Jan  9 08:15:24 webserver sshd[2]: Failed password for root from 192.168.1.1 port 23 ssh2
Jan  9 08:15:25 webserver sshd[3]: Failed password for root from 192.168.1.1 port 24 ssh2
Jan  9 08:15:26 webserver sshd[4]: Failed password for root from 192.168.1.1 port 25 ssh2
Jan  9 08:15:27 webserver sshd[5]: Failed password for root from 192.168.1.1 port 26 ssh2
EOF
```

**Expected**:
- 1 Brute Force alert triggered on 5th attempt

**Run**:
```bash
python siem_engine.py test_threshold.log
```

### Test 5: Just Below Threshold

**Create Test File** (only 4 failed attempts):
```bash
cat > test_below_threshold.log << EOF
Jan  9 08:15:23 webserver sshd[1]: Failed password for root from 192.168.1.1 port 22 ssh2
Jan  9 08:15:24 webserver sshd[2]: Failed password for root from 192.168.1.1 port 23 ssh2
Jan  9 08:15:25 webserver sshd[3]: Failed password for root from 192.168.1.1 port 24 ssh2
Jan  9 08:15:26 webserver sshd[4]: Failed password for root from 192.168.1.1 port 25 ssh2
EOF
```

**Expected**:
- 0 alerts (below threshold)

**Run**:
```bash
python siem_engine.py test_below_threshold.log
```

### Test 6: Time Window Expiry

**Create Test File** (attempts 6 minutes apart with 5-minute window):
```bash
cat > test_time_window.log << EOF
Jan  9 08:00:00 webserver sshd[1]: Failed password for root from 192.168.1.1 port 22 ssh2
Jan  9 08:01:00 webserver sshd[2]: Failed password for root from 192.168.1.1 port 23 ssh2
Jan  9 08:02:00 webserver sshd[3]: Failed password for root from 192.168.1.1 port 24 ssh2
Jan  9 08:06:00 webserver sshd[4]: Failed password for root from 192.168.1.1 port 25 ssh2
Jan  9 08:07:00 webserver sshd[5]: Failed password for root from 192.168.1.1 port 26 ssh2
EOF
```

**Expected**:
- 0 alerts (first 3 attempts expire before last 2)
- Never reaches threshold of 5 within window

**Run**:
```bash
python siem_engine.py test_time_window.log
```

### Test 7: Multiple IPs

**Create Test File**:
```bash
cat > test_multiple_ips.log << EOF
Jan  9 08:15:23 webserver sshd[1]: Failed password for root from 192.168.1.1 port 22 ssh2
Jan  9 08:15:24 webserver sshd[2]: Failed password for root from 192.168.1.2 port 22 ssh2
Jan  9 08:15:25 webserver sshd[3]: Failed password for root from 192.168.1.1 port 23 ssh2
Jan  9 08:15:26 webserver sshd[4]: Failed password for root from 192.168.1.2 port 23 ssh2
Jan  9 08:15:27 webserver sshd[5]: Failed password for root from 192.168.1.1 port 24 ssh2
EOF
```

**Expected**:
- 0 alerts (each IP only has 3 attempts, below threshold of 5)
- State correctly tracks IPs separately

**Run**:
```bash
python siem_engine.py test_multiple_ips.log
```

### Test 8: Unicode Characters

**Create Test File**:
```bash
cat > test_unicode.log << EOF
Jan  9 08:15:23 webserver sshd[1]: Failed password for 用户 from 192.168.1.1 port 22 ssh2
Jan  9 08:15:24 webserver sshd[2]: Failed password for tëst from 192.168.1.1 port 23 ssh2
Jan  9 08:15:25 webserver sshd[3]: Failed password for αβγ from 192.168.1.1 port 24 ssh2
Jan  9 08:15:26 webserver sshd[4]: Failed password for root from 192.168.1.1 port 25 ssh2
Jan  9 08:15:27 webserver sshd[5]: Failed password for admin from 192.168.1.1 port 26 ssh2
EOF
```

**Expected**:
- 1 Brute Force alert
- Unicode usernames preserved in evidence

**Run**:
```bash
python siem_engine.py test_unicode.log
```

### Test 9: Invalid Configuration

**Create Invalid Config**:
```bash
cat > invalid_config.yaml << EOF
detection_rules:
  - type: BruteForceDetection
    # Missing required rule_id
    rule_name: Test
    config:
      threshold: 5
EOF
```

**Expected**:
- Program exits with ConfigurationError
- Error message: "Rule 0 missing 'rule_id' field"

**Run**:
```bash
python siem_engine.py sample_logs/sample_auth.log --config invalid_config.yaml
```

### Test 10: Successful After Brute Force

**Create Test File**:
```bash
cat > test_success_after_brute.log << EOF
Jan  9 08:15:23 webserver sshd[1]: Failed password for alice from 192.168.1.1 port 22 ssh2
Jan  9 08:15:24 webserver sshd[2]: Failed password for alice from 192.168.1.1 port 23 ssh2
Jan  9 08:15:25 webserver sshd[3]: Failed password for alice from 192.168.1.1 port 24 ssh2
Jan  9 08:15:26 webserver sshd[4]: Accepted password for alice from 192.168.1.1 port 25 ssh2
EOF
```

**Expected**:
- 1 CRITICAL alert: Successful Login After Brute Force
- Evidence shows 3 failed + 1 success

**Run**:
```bash
python siem_engine.py test_success_after_brute.log
```

## Testing Checklist

Use this checklist to validate the SIEM Engine:

- [ ] Normal operation with sample logs
- [ ] Empty log file
- [ ] Malformed log lines
- [ ] Unicode characters in logs
- [ ] Missing required fields in logs
- [ ] Invalid timestamps
- [ ] Very long log lines (> 10 KB)
- [ ] Threshold boundary (exactly at threshold)
- [ ] Just below threshold
- [ ] Time window expiry
- [ ] Multiple unique IPs
- [ ] Out-of-order timestamps
- [ ] No configuration file (uses defaults)
- [ ] Invalid YAML configuration
- [ ] Invalid configuration values
- [ ] Missing configuration fields
- [ ] Non-existent log file
- [ ] Permission denied on log file
- [ ] Disk full during output (difficult to test)
- [ ] All outputs disabled
- [ ] Multiple alerts from same event
- [ ] Sustained attack over long period
- [ ] Very large number of unique IPs (stress test)

## Stress Testing

### Large Log File Test

Generate large log file for stress testing:

```bash
python3 << 'EOF'
import random
import datetime

with open('stress_test.log', 'w') as f:
    base_time = datetime.datetime(2026, 1, 9, 8, 0, 0)

    for i in range(100000):  # 100K events
        timestamp = base_time + datetime.timedelta(seconds=i)
        time_str = timestamp.strftime('%b %d %H:%M:%S')

        ip = f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}"
        user = random.choice(['root', 'admin', 'alice', 'bob', 'charlie'])
        port = random.randint(20000, 60000)

        event_type = random.choice(['failed', 'success', 'invalid'])

        if event_type == 'failed':
            line = f"{time_str} webserver sshd[{i}]: Failed password for {user} from {ip} port {port} ssh2\n"
        elif event_type == 'success':
            line = f"{time_str} webserver sshd[{i}]: Accepted password for {user} from {ip} port {port} ssh2\n"
        else:
            line = f"{time_str} webserver sshd[{i}]: Invalid user {user} from {ip} port {port}\n"

        f.write(line)

print("Generated stress_test.log with 100,000 events")
EOF
```

**Run Stress Test**:
```bash
time python siem_engine.py stress_test.log --verbose
```

**Monitor**:
- Execution time (should be < 1 minute)
- Memory usage (should be < 100 MB)
- CPU usage
- Alert count

## Conclusion

The SIEM Engine handles a wide variety of edge cases gracefully through:
- Comprehensive error handling
- Defensive coding practices
- Fallback mechanisms
- Clear error messages
- Continued operation after errors

All critical edge cases are handled without crashing or data loss.
