# File Integrity Monitoring with Smart Response

## Overview
An intelligent file integrity monitoring (FIM) system that not only detects unauthorized changes to critical files but also implements automated response playbooks. Goes beyond traditional FIM by learning legitimate application behavior to reduce false positives.

## Features
- **Real-time Monitoring**: Watches critical directories for any file modifications
- **Smart Learning**: Identifies which applications legitimately modify files
- **Automated Response Playbooks**: Pre-configured actions triggered by specific events
- **Version Control**: Git-like versioning for configuration files with rollback capability
- **Forensic Preservation**: Automatically creates forensic copies of modified files
- **Hash-based Detection**: Uses cryptographic hashes to detect even byte-level changes
- **Baseline Management**: Maintains known-good baseline of file states
- **Compliance Reporting**: Generates audit-ready reports for compliance requirements

## Response Playbooks

### File Modification Detected
1. Create forensic copy with timestamp
2. Calculate new file hash
3. Compare against whitelist of known-good hashes
4. Check which process made the modification
5. If unauthorized: Alert, isolate file, prepare rollback
6. If authorized: Update baseline, log change

### Suspicious Pattern Detected
1. Multiple rapid file changes
2. Changes during off-hours
3. System file modifications
4. Encryption pattern (potential ransomware)

### Automated Actions
- **Isolate**: Move file to quarantine
- **Rollback**: Restore from known-good version
- **Alert**: Send notifications via configured channels
- **Block**: Terminate offending process (if configured)
- **Forensic Copy**: Preserve evidence for analysis

## Installation

```bash
pip install -r requirements.txt
sudo python src/file_monitor.py --init
```

Note: Root/Administrator privileges required for system file monitoring.

## Configuration

Edit `config/monitor_config.yaml`:

```yaml
monitored_paths:
  - path: "/etc"
    recursive: true
    priority: "critical"
  - path: "C:\\Windows\\System32\\config"
    recursive: false
    priority: "critical"
  - path: "/home/user/.ssh"
    recursive: true
    priority: "high"
```

## Usage

### Initialize Baseline
```bash
python src/file_monitor.py --baseline
```

### Start Monitoring
```bash
python src/file_monitor.py --monitor
```

### Check Integrity
```bash
python src/file_monitor.py --verify
```

### Rollback File
```bash
python src/file_monitor.py --rollback /path/to/file --version 3
```

### View Change History
```bash
python src/file_monitor.py --history /path/to/file
```

### Generate Compliance Report
```bash
python src/file_monitor.py --report --format pdf --days 30
```

## Smart Learning

The system learns legitimate file modification patterns:

1. **Baseline Phase** (7 days): Learns which applications modify which files
2. **Training Phase** (30 days): Builds whitelist of legitimate processes
3. **Active Phase**: Flags modifications by unknown processes

### Whitelist Management
```bash
# Add process to whitelist
python src/file_monitor.py --whitelist-add "apt-get"

# Remove from whitelist
python src/file_monitor.py --whitelist-remove "suspicious.exe"

# View whitelist
python src/file_monitor.py --whitelist-show
```

## Monitored File Types

### Critical System Files
- Configuration files (/etc/*, C:\\Windows\\System32\\config\\*)
- SSH keys and certificates
- System binaries
- Boot files
- Registry files (Windows)

### Application Files
- Web server configs (nginx.conf, httpd.conf)
- Database configs
- Application settings

### User Files
- Documents directory (optional)
- Important project files
- Credentials and keys

## Version Control System

### How It Works
- Every change creates a new version
- Compressed storage to save space
- Metadata includes: timestamp, user, process, hash
- Quick rollback to any previous version

### Storage
```
.fim_versions/
  └── etc/
      └── ssh/
          └── sshd_config/
              ├── v1_20240101_120000.bak
              ├── v2_20240102_150000.bak
              └── metadata.json
```

## Alert Severity Levels

- **CRITICAL**: System file modified by unauthorized process
- **HIGH**: Config file changed during off-hours
- **MEDIUM**: File modified by unknown but signed application
- **LOW**: Whitelisted application made expected change
- **INFO**: Baseline update, scheduled change

## Integration Examples

### Slack Notifications
```yaml
notifications:
  slack:
    webhook_url: "https://hooks.slack.com/services/YOUR/WEBHOOK"
    severity_threshold: "HIGH"
```

### SIEM Integration
```yaml
siem:
  type: "syslog"
  server: "192.168.1.100"
  port: 514
  protocol: "UDP"
```

### Email Alerts
```yaml
email:
  smtp_server: "smtp.gmail.com"
  from: "fim@example.com"
  to: ["admin@example.com"]
  on_events: ["CRITICAL", "HIGH"]
```

## Advanced Features

### Ransomware Detection
Monitors for patterns indicating ransomware:
- Rapid file modifications
- File extension changes (.encrypted, .locked)
- Large number of files modified in short time
- Creation of ransom notes (README.txt, DECRYPT.txt)

**Response**: Immediate alert, process termination, network isolation

### Compliance Modes
Pre-configured for:
- PCI-DSS
- HIPAA
- SOC 2
- ISO 27001

### Performance Optimization
- Hash caching for large files
- Differential scanning (only changed files)
- Scheduled full scans during off-hours
- Resource throttling to avoid system impact

## API Usage

```python
from file_monitor import FileIntegrityMonitor

fim = FileIntegrityMonitor()
fim.add_path('/etc/ssh/sshd_config', priority='critical')
fim.start_monitoring()

# Register custom callback
def on_file_change(event):
    print(f"File changed: {event['path']}")
    if event['severity'] == 'CRITICAL':
        fim.rollback(event['path'])

fim.register_callback(on_file_change)
```

## Performance Metrics

- Memory usage: ~50-200 MB
- CPU usage: <5% during monitoring
- Disk I/O: Minimal (hash caching)
- Baseline scan time: ~1-10 minutes (depends on file count)
- Real-time detection latency: <1 second

## Security Considerations

- FIM database encrypted at rest
- Baseline stored with integrity verification
- Version archives are immutable
- Root/Admin privileges required (principle of least privilege)
- All actions logged for audit trail

## Roadmap

- [ ] Web-based management dashboard
- [ ] Machine learning for anomaly detection
- [ ] Cloud storage versioning (S3, Azure Blob)
- [ ] Kubernetes ConfigMap monitoring
- [ ] Docker container file system monitoring
- [ ] Mobile app for alerts

## License
MIT License - See LICENSE file for details
