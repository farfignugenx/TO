# Personal Behavioral Baseline Monitor

## Overview
A security monitoring tool that learns your normal computer usage patterns and detects anomalies that could indicate compromise or malicious activity.

## Features
- **File Access Pattern Analysis**: Tracks which files you typically access and when
- **Login Time Profiling**: Learns your normal login hours and flags unusual access times
- **Network Connection Monitoring**: Baselines outbound connections and alerts on new destinations
- **Process Behavior Tracking**: Monitors running processes and detects unusual patterns
- **Statistical Anomaly Detection**: Uses standard deviation analysis rather than signatures
- **Windows Integration**: Works with Windows Event Logs and Sysmon

## How It Works
1. **Baseline Phase** (7-14 days): Silently learns your behavior patterns
2. **Monitoring Phase**: Continuously compares current activity against baseline
3. **Alerting**: Flags deviations beyond configurable thresholds (default: 2 standard deviations)
4. **Self-Learning**: Adapts baseline over time for legitimate behavior changes

## Installation

### Python Version
```bash
pip install -r requirements.txt
python src/baseline_monitor.py --baseline-days 7
```

### Windows PowerShell Version
```powershell
.\src\Baseline-Monitor.ps1 -BaselineDays 7
```

## Configuration
Edit `config/config.yaml` to customize:
- Monitoring directories
- Alert thresholds
- Notification methods (email, Slack, Discord)
- Baseline update frequency
- Exclusion patterns

## Usage

### Start Baseline Learning
```bash
python src/baseline_monitor.py --mode baseline --duration 7
```

### Start Active Monitoring
```bash
python src/baseline_monitor.py --mode monitor
```

### View Current Baseline
```bash
python src/baseline_monitor.py --show-baseline
```

### Generate Report
```bash
python src/baseline_monitor.py --report --days 30
```

## Alert Types
- **Temporal Anomaly**: Login/activity outside normal hours
- **File Access Anomaly**: Unusual file access patterns
- **Network Anomaly**: Connection to previously unseen IP/domain
- **Process Anomaly**: New or unusual process behavior
- **Volume Anomaly**: Unusual amount of file reads/writes

## Requirements
- Python 3.8+ or PowerShell 5.1+
- Administrator/root privileges for system monitoring
- Optional: Sysmon (Windows) for enhanced telemetry

## Security Considerations
- Baseline data is stored encrypted locally
- No data leaves your machine unless you configure external alerts
- Can run entirely offline for maximum privacy

## Roadmap
- [ ] Machine learning for more sophisticated pattern recognition
- [ ] Cross-platform support (macOS, Linux)
- [ ] Integration with SIEM systems
- [ ] Mobile app for alerts
- [ ] Automated response playbooks

## License
MIT License - See LICENSE file for details
