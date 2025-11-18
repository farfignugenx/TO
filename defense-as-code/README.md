# Defense as Code

A comprehensive suite of security automation tools for personal computer defense. These projects implement "Defense as Code" principles - treating security as programmable infrastructure with automated detection, response, and continuous monitoring.

## Overview

This collection contains five enterprise-grade security tools designed for personal use:

1. **Personal Behavioral Baseline Monitor** - Learns your normal behavior and detects anomalies
2. **Automated Threat Hunt Pipeline** - Continuously hunts for threats using threat intelligence
3. **File Integrity Monitoring with Smart Response** - Monitors files with automated response playbooks
4. **Personal Security Posture Dashboard** - Comprehensive security metrics with gamification
5. **Network Traffic Anomaly Detector** - ML-based network monitoring and threat detection

## Philosophy

Traditional security tools are reactive and signature-based. This collection takes a proactive, behavior-based approach:

- **Learn Normal → Detect Abnormal**: Establish baselines of legitimate activity
- **Automate Everything**: From detection to response to remediation
- **Privacy First**: All processing happens locally on your machine
- **Actionable Intelligence**: Every alert includes context and remediation steps
- **Continuous Improvement**: Systems learn and adapt over time

## Quick Start

### Prerequisites

- Python 3.8 or higher
- Administrator/root privileges (for system monitoring)
- 2GB+ RAM recommended
- 10GB+ free disk space

### Installation

```bash
# Clone the repository
git clone <repository-url>
cd defense-as-code

# Install all tools at once
./install_all.sh

# Or install individual tools
cd behavioral-baseline-monitor
pip install -r requirements.txt
python src/baseline_monitor.py --init
```

### Getting Started

Each tool has its own directory with complete documentation:

```
defense-as-code/
├── behavioral-baseline-monitor/     # Behavioral anomaly detection
├── threat-hunt-pipeline/            # Threat intelligence hunting
├── file-integrity-monitor/          # File change monitoring
├── security-posture-dashboard/      # Security metrics dashboard
└── network-anomaly-detector/        # Network traffic analysis
```

## Projects

### 1. Personal Behavioral Baseline Monitor

Learns your normal computer usage patterns and flags anomalies that could indicate compromise.

**Key Features:**
- File access pattern analysis
- Login time profiling
- Network connection monitoring
- Process behavior tracking
- Statistical anomaly detection

**Use Cases:**
- Detect unauthorized account access
- Identify malware behavior
- Catch insider threats
- Monitor suspicious file access

[→ Full Documentation](./behavioral-baseline-monitor/README.md)

---

### 2. Automated Threat Hunt Pipeline

Continuously ingests threat intelligence feeds and proactively searches your system for Indicators of Compromise (IoCs).

**Key Features:**
- Multi-source threat intelligence (CISA KEV, AlienVault OTX, abuse.ch)
- Automated daily threat hunts
- File hash, IP, domain, and registry key scanning
- Contextual threat reports
- Network device scanning

**Use Cases:**
- Proactive malware detection
- Zero-day threat hunting
- Supply chain attack detection
- IoT device compromise detection

[→ Full Documentation](./threat-hunt-pipeline/README.md)

---

### 3. File Integrity Monitoring with Smart Response

Monitors critical files for unauthorized changes with automated response capabilities.

**Key Features:**
- Real-time file change detection
- Smart process whitelisting
- Automated response playbooks
- Git-like file versioning
- Ransomware detection
- One-click rollback

**Use Cases:**
- Detect configuration tampering
- Ransomware early warning
- Compliance monitoring (PCI-DSS, HIPAA)
- System file integrity
- SSH key monitoring

[→ Full Documentation](./file-integrity-monitor/README.md)

---

### 4. Personal Security Posture Dashboard

Comprehensive security dashboard that scores your security posture and provides automated remediation.

**Key Features:**
- Security score (0-100)
- Patch status monitoring
- Open port analysis
- Service review
- One-click fixes
- Gamification (achievements, streaks)
- Historical tracking

**Use Cases:**
- Maintain security hygiene
- Compliance reporting
- Security awareness
- Patch management
- Configuration hardening

[→ Full Documentation](./security-posture-dashboard/README.md)

---

### 5. Network Traffic Anomaly Detector

ML-based network monitoring that detects threats through behavioral analysis of network traffic.

**Key Features:**
- Machine learning anomaly detection
- Beaconing detection (C2 communication)
- Data exfiltration detection
- New device discovery
- VirusTotal integration
- Visual network timeline
- Forensic packet capture

**Use Cases:**
- Malware C2 detection
- Data breach detection
- IoT device monitoring
- Home network security
- Insider threat detection

[→ Full Documentation](./network-anomaly-detector/README.md)

---

## Architecture

### Design Principles

1. **Defense in Depth**: Multiple layers of detection
2. **Assume Breach**: Design for detection, not just prevention
3. **Automation First**: Minimize manual intervention
4. **Privacy by Design**: No data leaves your system
5. **Open Source**: Transparent, auditable, modifiable

### Integration Points

All tools can work independently or together:

```
┌─────────────────────────────────────────────┐
│  Personal Security Posture Dashboard        │  ← Central view
└─────────────────┬───────────────────────────┘
                  │
    ┌─────────────┼─────────────┐
    │             │             │
    ▼             ▼             ▼
┌─────────┐  ┌─────────┐  ┌─────────┐
│Behavior │  │  File   │  │ Network │
│ Monitor │  │   FIM   │  │ Anomaly │
└─────────┘  └─────────┘  └─────────┘
                  │
                  ▼
           ┌─────────────┐
           │   Threat    │
           │  Hunting    │
           └─────────────┘
```

### Data Flow

1. **Collection**: Each tool collects its domain-specific data
2. **Analysis**: Local analysis using baselines and ML models
3. **Detection**: Anomalies flagged with confidence scores
4. **Response**: Automated or manual response actions
5. **Learning**: Baselines update with legitimate changes

## Use Cases

### Home User
- Monitor family computers for malware
- Secure home network and IoT devices
- Maintain good security hygiene
- Learn about security through gamification

### Remote Worker
- Secure work-from-home setup
- Detect compromise of work devices
- Maintain compliance requirements
- Monitor VPN and network security

### Security Professional
- Lab environment monitoring
- Malware analysis sandbox
- Threat research
- Custom detection development

### Small Business
- Cost-effective endpoint security
- Compliance monitoring
- Incident detection and response
- Security awareness

## Performance Impact

All tools are designed to be lightweight:

- **CPU Usage**: <5% during normal operation
- **Memory Usage**: 100-500 MB per tool
- **Disk Usage**: 1-10 GB for logs and databases
- **Network Impact**: Minimal (local analysis)

## Privacy and Security

### Data Privacy
- All data processing is local
- No telemetry or analytics sent externally
- Optional VirusTotal integration (user controlled)
- Encrypted databases
- Configurable data retention

### Security
- Open source and auditable
- No backdoors or hidden features
- Secure default configurations
- Regular security updates
- Community reviewed

## Roadmap

### Short Term (Q1 2024)
- [ ] Web-based central dashboard
- [ ] Docker containerization
- [ ] Windows MSI installer
- [ ] macOS DMG installer
- [ ] Mobile companion apps

### Medium Term (Q2-Q3 2024)
- [ ] Deep learning models
- [ ] Cloud sync (optional, encrypted)
- [ ] Kubernetes integration
- [ ] SOAR platform integration
- [ ] Threat intel sharing (anonymous)

### Long Term (Q4 2024+)
- [ ] EDR-level capabilities
- [ ] Managed service option
- [ ] Enterprise features
- [ ] Compliance automation
- [ ] AI-powered analysis

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](./CONTRIBUTING.md) for guidelines.

### Areas for Contribution
- New detection algorithms
- Platform support (BSD, ARM, etc.)
- Integration with other tools
- Documentation improvements
- Bug fixes and performance optimization
- Threat intelligence sources

## Support

- **Documentation**: Each tool has comprehensive README
- **Issues**: Report bugs via GitHub Issues
- **Discussions**: Join our community discussions
- **Security**: Report vulnerabilities privately to security@example.com

## License

MIT License - See [LICENSE](../LICENSE) for details.

## Acknowledgments

This project builds upon research and tools from:
- MITRE ATT&CK Framework
- OWASP Security Projects
- Open Source Security Community
- Academic research in anomaly detection
- Threat intelligence community

## Disclaimer

These tools are provided for legitimate security purposes. Users are responsible for:
- Complying with applicable laws and regulations
- Obtaining necessary permissions for monitoring
- Using tools ethically and responsibly
- Understanding privacy implications

---

**Built with ❤️ for the cybersecurity community**

*"The best defense is a good offense - hunt threats before they hunt you."*
