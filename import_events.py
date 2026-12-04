"""Normalize journalctl SSH and Wazuh JSON alert exports without network access."""
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re

SSH = re.compile(r'^(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?(\S+) from (\S+) port \d+(?:\s|$)')


def normalize(records, format_name):
    if format_name == 'audit':
        return records, 0
    events, skipped = [], 0
    for number, record in enumerate(records, 1):
        if not isinstance(record, dict):
            raise ValueError(f'record {number} must be an object')
        identifier = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()[:16] + f'-{number}'
        if format_name == 'journal':
            match = SSH.match(record.get('MESSAGE', ''))
            if record.get('SYSLOG_IDENTIFIER') not in ('sshd', 'sshd-session') or not match:
                skipped += 1
                continue
            status, account, ip = match.groups()
            stamp = datetime.fromtimestamp(int(record['__REALTIME_TIMESTAMP']) / 1000000, timezone.utc).isoformat()
            events.append(dict(id=identifier, time=stamp, account=account, ip=str(ipaddress.ip_address(ip)),
                               tenant='host', action='login', result='failure' if status == 'Failed' else 'success'))
        elif format_name == 'wazuh':
            # Decode Wazuh's actual full_log when it contains a recognized sshd event.
            data = record.get('data') or {}
            message = record.get('full_log', '')
            message = re.sub(r'^.*?sshd(?:-session)?\[\d+\]:\s*', '', message)
            match = SSH.match(message)
            if not match:
                skipped += 1
                continue
            status, account, ip = match.groups()
            events.append(dict(id=identifier, time=record['timestamp'], account=account,
                               tenant=str((record.get('agent') or {}).get('id', 'host')),
                               action='login', result='failure' if status == 'Failed' else 'success',
                               ip=str(ipaddress.ip_address(data.get('srcip') or ip))))
        else:
            raise ValueError('format must be audit, journal or wazuh')
    return events, skipped
