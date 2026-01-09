"""
SSH Authentication Log Parser

Parses SSH authentication logs from common formats (auth.log, secure) and
normalizes them into structured events.

Time Complexity: O(1) per log line (constant time regex matching)
Space Complexity: O(1) per event (fixed-size event dictionary)
"""

import re
import logging
from datetime import datetime
from typing import Dict, Optional, Iterator, TextIO
from dataclasses import dataclass, asdict
from enum import Enum


# Configure module logger
logger = logging.getLogger(__name__)


class EventType(Enum):
    """SSH authentication event types."""
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILED = "login_failed"
    INVALID_USER = "invalid_user"
    SESSION_OPENED = "session_opened"
    SESSION_CLOSED = "session_closed"
    CONNECTION_CLOSED = "connection_closed"
    PUBLICKEY_AUTH = "publickey_auth"
    PASSWORD_AUTH = "password_auth"
    UNKNOWN = "unknown"


@dataclass
class SSHEvent:
    """
    Normalized SSH authentication event.

    Attributes:
        timestamp: Event timestamp (ISO 8601 format)
        event_type: Type of authentication event
        source_ip: Source IP address
        username: Username (if available)
        port: SSH port number
        protocol: SSH protocol version
        raw_log: Original log line for reference
        hostname: Host where event occurred
        process_id: SSH daemon process ID
    """
    timestamp: str
    event_type: EventType
    source_ip: Optional[str] = None
    username: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    raw_log: Optional[str] = None
    hostname: Optional[str] = None
    process_id: Optional[int] = None

    def to_dict(self) -> Dict:
        """Convert event to dictionary for JSON serialization."""
        event_dict = asdict(self)
        event_dict['event_type'] = self.event_type.value
        return event_dict


class SSHLogParser:
    """
    Parser for SSH authentication logs.

    Supports common log formats from:
    - /var/log/auth.log (Debian/Ubuntu)
    - /var/log/secure (RedHat/CentOS)

    Uses streaming approach to handle large files efficiently.
    """

    # Regex patterns for different SSH log types
    # Pattern groups: timestamp, hostname, process, pid, message
    BASE_PATTERN = r'(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\w+)\[(\d+)\]:\s+(.+)'

    # Specific event patterns
    PATTERNS = {
        EventType.LOGIN_SUCCESS: re.compile(
            r'Accepted\s+(password|publickey)\s+for\s+(\S+)\s+from\s+([\d.]+)\s+port\s+(\d+)\s+ssh(\d+)',
            re.IGNORECASE
        ),
        EventType.LOGIN_FAILED: re.compile(
            r'Failed\s+(password|publickey)\s+for\s+(?:invalid\s+user\s+)?(\S+)\s+from\s+([\d.]+)\s+port\s+(\d+)\s+ssh(\d+)',
            re.IGNORECASE
        ),
        EventType.INVALID_USER: re.compile(
            r'Invalid\s+user\s+(\S+)\s+from\s+([\d.]+)\s+port\s+(\d+)',
            re.IGNORECASE
        ),
        EventType.SESSION_OPENED: re.compile(
            r'pam_unix\(sshd:session\):\s+session\s+opened\s+for\s+user\s+(\S+)',
            re.IGNORECASE
        ),
        EventType.SESSION_CLOSED: re.compile(
            r'pam_unix\(sshd:session\):\s+session\s+closed\s+for\s+user\s+(\S+)',
            re.IGNORECASE
        ),
        EventType.CONNECTION_CLOSED: re.compile(
            r'Connection\s+closed\s+by\s+(?:authenticating\s+user\s+)?(\S+)?\s*([\d.]+)\s+port\s+(\d+)',
            re.IGNORECASE
        ),
    }

    def __init__(self, year: Optional[int] = None):
        """
        Initialize SSH log parser.

        Args:
            year: Year to use for timestamps (SSH logs often don't include year).
                  Defaults to current year.
        """
        self.year = year or datetime.now().year
        self.stats = {
            'total_lines': 0,
            'parsed_events': 0,
            'parse_errors': 0,
            'malformed_lines': 0
        }

    def parse_timestamp(self, timestamp_str: str) -> str:
        """
        Parse SSH log timestamp and convert to ISO 8601 format.

        Args:
            timestamp_str: Timestamp string (e.g., "Jan 9 08:15:23")

        Returns:
            ISO 8601 formatted timestamp

        Time Complexity: O(1) - constant time string parsing
        """
        try:
            # Parse timestamp and add current year
            dt = datetime.strptime(f"{self.year} {timestamp_str}", "%Y %b %d %H:%M:%S")
            return dt.isoformat()
        except ValueError as e:
            logger.warning(f"Failed to parse timestamp '{timestamp_str}': {e}")
            # Return current time as fallback
            return datetime.now().isoformat()

    def parse_line(self, line: str) -> Optional[SSHEvent]:
        """
        Parse a single SSH log line into a normalized event.

        Args:
            line: Raw log line from SSH authentication log

        Returns:
            SSHEvent object if parsing successful, None otherwise

        Time Complexity: O(1) - constant number of regex matches
        Space Complexity: O(1) - fixed-size event object

        Edge Cases:
        - Malformed log lines: Returns None and logs warning
        - Missing fields: Populates available fields, others set to None
        - Unknown event types: Creates event with UNKNOWN type
        """
        self.stats['total_lines'] += 1

        if not line or not line.strip():
            return None

        try:
            # Parse base log structure
            base_match = re.match(self.BASE_PATTERN, line)
            if not base_match:
                logger.debug(f"Line doesn't match base pattern: {line[:100]}")
                self.stats['malformed_lines'] += 1
                return None

            timestamp_str, hostname, process, pid, message = base_match.groups()
            timestamp = self.parse_timestamp(timestamp_str)

            # Try to match specific event patterns
            for event_type, pattern in self.PATTERNS.items():
                match = pattern.search(message)
                if match:
                    event = self._create_event(
                        event_type, timestamp, hostname, int(pid),
                        message, match, line
                    )
                    self.stats['parsed_events'] += 1
                    return event

            # If no specific pattern matches, create generic event
            logger.debug(f"No specific pattern matched for: {message[:100]}")
            event = SSHEvent(
                timestamp=timestamp,
                event_type=EventType.UNKNOWN,
                hostname=hostname,
                process_id=int(pid),
                raw_log=line.strip()
            )
            self.stats['parsed_events'] += 1
            return event

        except Exception as e:
            logger.error(f"Error parsing line: {e}\nLine: {line[:100]}")
            self.stats['parse_errors'] += 1
            return None

    def _create_event(
        self,
        event_type: EventType,
        timestamp: str,
        hostname: str,
        pid: int,
        message: str,
        match: re.Match,
        raw_log: str
    ) -> SSHEvent:
        """
        Create SSHEvent from parsed components.

        Args:
            event_type: Type of SSH event
            timestamp: ISO 8601 timestamp
            hostname: Host where event occurred
            pid: Process ID
            message: Log message
            match: Regex match object with captured groups
            raw_log: Original log line

        Returns:
            Populated SSHEvent object
        """
        event = SSHEvent(
            timestamp=timestamp,
            event_type=event_type,
            hostname=hostname,
            process_id=pid,
            raw_log=raw_log.strip()
        )

        # Extract fields based on event type
        if event_type in (EventType.LOGIN_SUCCESS, EventType.LOGIN_FAILED):
            # Groups: auth_method, username, ip, port, ssh_version
            groups = match.groups()
            event.protocol = groups[0] if len(groups) > 0 else None
            event.username = groups[1] if len(groups) > 1 else None
            event.source_ip = groups[2] if len(groups) > 2 else None
            event.port = int(groups[3]) if len(groups) > 3 else None

        elif event_type == EventType.INVALID_USER:
            # Groups: username, ip, port
            groups = match.groups()
            event.username = groups[0] if len(groups) > 0 else None
            event.source_ip = groups[1] if len(groups) > 1 else None
            event.port = int(groups[2]) if len(groups) > 2 else None

        elif event_type in (EventType.SESSION_OPENED, EventType.SESSION_CLOSED):
            # Groups: username
            event.username = match.group(1)

        elif event_type == EventType.CONNECTION_CLOSED:
            # Groups: username (optional), ip, port
            groups = match.groups()
            event.username = groups[0] if groups[0] else None
            event.source_ip = groups[1] if len(groups) > 1 else None
            event.port = int(groups[2]) if len(groups) > 2 else None

        return event

    def parse_file(self, file_path: str) -> Iterator[SSHEvent]:
        """
        Parse SSH log file in streaming fashion.

        Args:
            file_path: Path to SSH authentication log file

        Yields:
            SSHEvent objects for each successfully parsed log line

        Time Complexity: O(n) where n is number of log lines
        Space Complexity: O(1) - streams file, doesn't load into memory

        Benefits:
        - Memory efficient: Processes one line at a time
        - Handles large files: Can process GB-sized logs
        - Early filtering: Can stop iteration when needed
        """
        try:
            with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                yield from self.parse_stream(f)
        except FileNotFoundError:
            logger.error(f"Log file not found: {file_path}")
            raise
        except PermissionError:
            logger.error(f"Permission denied reading log file: {file_path}")
            raise
        except Exception as e:
            logger.error(f"Error reading log file {file_path}: {e}")
            raise

    def parse_stream(self, stream: TextIO) -> Iterator[SSHEvent]:
        """
        Parse SSH logs from a stream (file handle, stdin, etc.).

        Args:
            stream: Text stream to read log lines from

        Yields:
            SSHEvent objects for each successfully parsed log line

        Time Complexity: O(n) where n is number of log lines
        Space Complexity: O(1) - processes one line at a time
        """
        for line_num, line in enumerate(stream, 1):
            try:
                event = self.parse_line(line)
                if event:
                    yield event
            except Exception as e:
                logger.error(f"Error parsing line {line_num}: {e}")
                self.stats['parse_errors'] += 1

    def get_stats(self) -> Dict[str, int]:
        """
        Get parsing statistics.

        Returns:
            Dictionary with parsing statistics
        """
        return self.stats.copy()

    def reset_stats(self):
        """Reset parsing statistics."""
        self.stats = {
            'total_lines': 0,
            'parsed_events': 0,
            'parse_errors': 0,
            'malformed_lines': 0
        }
