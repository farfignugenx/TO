# Automated Threat Hunt Pipeline

## Overview
An automated threat hunting system that continuously ingests threat intelligence feeds and searches your system for Indicators of Compromise (IoCs). Proactively detects threats before they cause damage.

## Features
- **Multi-Source Threat Intelligence**: Integrates CISA KEV, AlienVault OTX, abuse.ch, and custom feeds
- **Comprehensive IoC Scanning**: Searches for malicious hashes, IPs, domains, registry keys, and file paths
- **Automated Daily Hunts**: Scheduled scanning with fresh threat intelligence
- **Contextual Reporting**: Provides context about threats and recommended actions
- **Network Device Support**: Extends to home network devices (routers, IoT, NAS)
- **Historical Tracking**: Maintains database of all hunts and findings
- **Custom Feed Support**: Add your own threat intelligence sources

## Supported IoC Types
- File hashes (MD5, SHA1, SHA256)
- IP addresses (both IPv4 and IPv6)
- Domain names
- URLs
- Registry keys (Windows)
- File paths and patterns
- Mutex names
- Email addresses

## Threat Intelligence Sources
- **CISA KEV**: Known Exploited Vulnerabilities Catalog
- **AlienVault OTX**: Open Threat Exchange
- **abuse.ch**: URLhaus, MalwareBazaar, ThreatFox
- **Custom Feeds**: Support for STIX, CSV, JSON formats

## Installation

```bash
pip install -r requirements.txt
python src/threat_hunt.py --init
```

## Configuration

Edit `config/feeds.yaml` to configure threat intelligence sources:

```yaml
feeds:
  - name: "CISA KEV"
    url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    type: "json"
    enabled: true

  - name: "AlienVault OTX"
    url: "https://otx.alienvault.com/api/v1/pulses/subscribed"
    type: "otx"
    api_key: "YOUR_API_KEY"
    enabled: true
```

## Usage

### Initialize and Update Feeds
```bash
python src/threat_hunt.py --update-feeds
```

### Run Full System Hunt
```bash
python src/threat_hunt.py --hunt-all
```

### Search for Specific IoC
```bash
python src/threat_hunt.py --search-hash "d41d8cd98f00b204e9800998ecf8427e"
python src/threat_hunt.py --search-ip "192.0.2.1"
python src/threat_hunt.py --search-domain "malicious.example.com"
```

### Schedule Daily Hunts
```bash
python src/threat_hunt.py --schedule-daily --time "02:00"
```

### Generate Report
```bash
python src/threat_hunt.py --report --days 30
```

## Hunt Types

### File Hash Hunt
Calculates hashes of all executables and compares against known malware databases.

### Network Hunt
Checks active connections, DNS cache, and browser history against malicious IPs/domains.

### Registry Hunt (Windows)
Scans registry for known malicious keys and persistence mechanisms.

### Process Hunt
Examines running processes for suspicious names, paths, or behaviors.

### Scheduled Task Hunt
Identifies suspicious scheduled tasks that could indicate persistence.

## Output Examples

```
[HIGH] Malicious File Detected
  Hash: 44d88612fea8a8f36de82e1278abb02f
  Location: C:\Users\Public\suspicious.exe
  Threat: Emotet Banking Trojan
  Source: abuse.ch MalwareBazaar
  Recommendation: Quarantine file immediately, run full antivirus scan

[MEDIUM] Suspicious Network Connection
  IP: 192.0.2.100
  Port: 4444
  Process: unknown.exe
  Threat: Known C2 server
  Source: AlienVault OTX
  Recommendation: Block IP at firewall, investigate process
```

## Response Playbooks

The system includes automated response capabilities:

- **File IoC Match**: Quarantine file, create forensic copy, calculate hash, submit to VirusTotal
- **Network IoC Match**: Log connection details, block IP (optional), alert user
- **Registry IoC Match**: Export registry key, remove if configured, log change
- **Process IoC Match**: Capture process memory dump, terminate if configured, alert

## Extending to Network Devices

```bash
python src/threat_hunt.py --scan-network --range "192.168.1.0/24"
```

Supports scanning:
- Router DNS logs
- Network traffic captures
- IoT device connections
- NAS file systems

## API Integration

```python
from threat_hunt import ThreatHunter

hunter = ThreatHunter()
hunter.update_feeds()
results = hunter.hunt_files('/path/to/scan')

for match in results:
    print(f"Threat found: {match['description']}")
```

## Performance

- Full system scan: ~5-15 minutes (depends on file count)
- Feed update: ~2-5 minutes
- Memory usage: ~200-500 MB
- CPU usage: Low priority background process

## Privacy & Security

- All scanning is local - no files uploaded to external services
- Threat intelligence feeds are cached locally
- Optional VirusTotal integration (requires explicit consent)
- All data stored encrypted

## Roadmap

- [ ] YARA rule integration
- [ ] Sigma rule support for log analysis
- [ ] Machine learning for anomaly scoring
- [ ] Integration with EDR platforms
- [ ] Mobile device support
- [ ] Cloud storage scanning (Dropbox, OneDrive, Google Drive)

## License
MIT License - See LICENSE file for details
