# Network Traffic Anomaly Detector

## Overview
An intelligent network traffic monitoring system that uses machine learning to detect anomalous patterns indicating security threats. Passively monitors your home network for unusual activity, new devices, beaconing behavior, and potential data exfiltration.

## Features
- **Passive Monitoring**: Non-intrusive traffic capture and analysis
- **ML-Based Detection**: Uses machine learning to identify abnormal patterns
- **Behavioral Baseline**: Learns normal network behavior over time
- **Device Discovery**: Identifies all devices on your network
- **Beaconing Detection**: Identifies C2 communication patterns
- **Data Exfiltration Detection**: Monitors for unusual upload volumes
- **Visual Timeline**: Interactive timeline of all network activity
- **VirusTotal Integration**: Automatic reputation checks for suspicious IPs/domains
- **Real-time Alerts**: Immediate notifications for critical threats
- **Forensic Mode**: Detailed packet capture for investigation

## Detection Capabilities

### Anomalies Detected
- **New Device**: Unknown device joins network
- **Port Scanning**: Systematic port scanning activity
- **Beaconing**: Regular periodic connections (potential C2)
- **Data Exfiltration**: Unusual upload volumes
- **DGA Domains**: Domain Generation Algorithm patterns
- **Lateral Movement**: Unusual inter-device communication
- **Protocol Anomalies**: Unexpected protocols or ports
- **Geo-Anomalies**: Connections to unusual countries
- **Time Anomalies**: Activity during unusual hours

### Attack Detection
- Malware C2 communication
- Ransomware data exfiltration
- IoT botnet activity
- ARP spoofing/poisoning
- DNS tunneling
- Cryptomining traffic
- Port scans and network reconnaissance

## Installation

### Requirements
- Root/Administrator privileges (for packet capture)
- Python 3.8+
- libpcap (Linux/Mac) or WinPcap/Npcap (Windows)

### Setup
```bash
pip install -r requirements.txt
sudo python src/network_detector.py --init
```

### Capture Interface Setup
```bash
# List available interfaces
sudo python src/network_detector.py --list-interfaces

# Start monitoring
sudo python src/network_detector.py --monitor --interface eth0
```

## Usage

### Start Monitoring
```bash
# Start with default interface
sudo python src/network_detector.py --monitor

# Monitor specific interface
sudo python src/network_detector.py --monitor --interface wlan0

# Run in background
sudo python src/network_detector.py --monitor --daemon
```

### Baseline Learning
```bash
# Create 7-day baseline
sudo python src/network_detector.py --baseline --days 7
```

### View Network Map
```bash
python src/network_detector.py --show-devices
```

### Analyze Specific IP
```bash
python src/network_detector.py --analyze-ip 192.168.1.100
```

### Generate Report
```bash
python src/network_detector.py --report --days 30 --format html
```

### Export PCAP
```bash
# Export traffic for specific IP
python src/network_detector.py --export-pcap --ip 192.168.1.100 --output capture.pcap
```

## Web Interface

Start the web dashboard:
```bash
python src/network_detector.py --serve --port 8080
```

Access at: http://localhost:8080

### Dashboard Features
- Real-time traffic visualization
- Network topology map
- Device list with details
- Alert timeline
- Packet capture viewer
- Traffic statistics

## Machine Learning Models

### Supervised Models
- **Random Forest**: Connection pattern classification
- **Isolation Forest**: Anomaly detection
- **Neural Network**: Deep packet inspection

### Unsupervised Models
- **K-Means Clustering**: Device behavior grouping
- **Autoencoder**: Traffic pattern anomaly detection
- **Time Series Analysis**: Beaconing detection

### Feature Engineering
- Packet size distribution
- Inter-arrival times
- Flow duration
- Byte ratios (upload/download)
- Protocol distribution
- DNS query patterns
- Connection frequency

## Configuration

Edit `config/detector_config.yaml`:

```yaml
monitoring:
  interface: "auto"  # or specific interface
  promiscuous_mode: false
  capture_filter: "tcp or udp"
  snapshot_length: 65535

detection:
  ml_enabled: true
  baseline_days: 7
  anomaly_threshold: 0.8
  min_confidence: 0.7

alerts:
  email:
    enabled: true
    to: ["admin@example.com"]
  slack:
    enabled: false
    webhook_url: ""
```

## Detection Examples

### Beaconing Detection
```
[HIGH] Beaconing Detected
  Source: 192.168.1.105
  Destination: 203.0.113.50:443
  Pattern: Connection every 60 seconds (±5s)
  Duration: 2 hours
  Confidence: 95%
  Recommendation: Investigate device for malware
```

### Data Exfiltration
```
[CRITICAL] Data Exfiltration Suspected
  Source: 192.168.1.110
  Destination: unknown-server.example.com
  Upload Volume: 2.5 GB in 10 minutes
  Normal Baseline: 50 MB/day average
  Deviation: 50x normal
  Recommendation: Isolate device immediately
```

### New Device Alert
```
[MEDIUM] Unknown Device Joined Network
  MAC: 00:11:22:33:44:55
  IP: 192.168.1.150 (DHCP)
  Device Type: IoT Camera (fingerprint match)
  First Seen: 2024-01-15 14:30
  Recommendation: Verify device legitimacy
```

## VirusTotal Integration

Automatically checks suspicious IPs and domains:

```yaml
virustotal:
  api_key: "YOUR_API_KEY"
  auto_check: true
  check_threshold: "medium"  # Check medium+ severity alerts
  cache_results: true
  cache_ttl_hours: 24
```

## Performance

- Memory usage: 100-500 MB (depends on traffic volume)
- CPU usage: 5-15% (passive monitoring)
- Storage: ~1-10 GB/day for full packet capture
- Detection latency: <1 second for real-time alerts

## Forensic Mode

Enable detailed packet capture for investigation:

```bash
# Start forensic capture
sudo python src/network_detector.py --forensic --duration 3600

# Analyze forensic data
python src/network_detector.py --analyze-forensic --file capture.pcap
```

Forensic mode captures:
- Full packet payloads
- Protocol details
- TLS handshakes
- DNS queries/responses
- HTTP headers and requests

## Network Visualization

### Traffic Timeline
Interactive timeline showing:
- Connection events
- Anomaly markers
- Device activity
- Alert notifications

### Network Topology
Visual network map showing:
- Device relationships
- Traffic volume (thickness)
- Device types (icons)
- Trust levels (colors)

### Flow Diagrams
Sankey diagrams showing:
- Traffic flows between devices
- Protocol distribution
- Bandwidth usage

## Integration

### SIEM Integration
Export alerts to:
- Splunk
- ELK Stack
- QRadar
- ArcSight

```yaml
siem:
  type: "syslog"
  server: "192.168.1.100"
  port: 514
  format: "CEF"  # Common Event Format
```

### Home Assistant Integration
```yaml
home_assistant:
  enabled: true
  mqtt_broker: "192.168.1.100"
  mqtt_topic: "network/anomalies"
```

### Router Integration
Import data from:
- pfSense
- OPNsense
- DD-WRT
- OpenWrt

## Privacy Considerations

- Packet payloads are not stored by default
- Only connection metadata is retained
- Local processing - no data sent to cloud
- Encrypted database storage
- Configurable data retention periods

## Advanced Features

### Device Fingerprinting
Identifies device types by:
- DHCP fingerprinting
- User-Agent strings
- MAC OUI lookup
- Traffic patterns
- Service banners

### Protocol Analysis
Deep inspection of:
- HTTP/HTTPS
- DNS
- SMTP/IMAP
- SMB/CIFS
- SSH
- RDP
- Custom protocols

### Automated Response
```yaml
automated_response:
  enabled: false
  actions:
    - type: "block_ip"
      severity: "critical"
      duration_minutes: 60
    - type: "isolate_device"
      severity: "critical"
      requires_confirmation: true
    - type: "capture_packets"
      severity: "high"
      duration_seconds: 300
```

## API Usage

```python
from network_detector import NetworkDetector

detector = NetworkDetector(interface='eth0')
detector.start_monitoring()

# Register callback for anomalies
def on_anomaly(event):
    print(f"Anomaly detected: {event['description']}")
    if event['severity'] == 'CRITICAL':
        detector.capture_forensics(event['src_ip'], duration=600)

detector.register_callback(on_anomaly)
```

## Training Custom Models

```bash
# Export training data
python src/network_detector.py --export-training-data --days 30

# Train new model
python src/network_detector.py --train-model --algorithm random_forest

# Evaluate model
python src/network_detector.py --evaluate-model --test-size 0.2
```

## Troubleshooting

### Capture Issues
```bash
# Check permissions
sudo setcap cap_net_raw,cap_net_admin=eip $(which python)

# Verify interface
ip link show

# Test capture
sudo tcpdump -i eth0 -c 10
```

### Performance Issues
- Reduce capture filter scope
- Disable ML models temporarily
- Increase hardware resources
- Adjust retention periods

## Roadmap

- [ ] Deep Learning models (LSTM, Transformer)
- [ ] IPv6 support improvements
- [ ] Cloud traffic analysis
- [ ] Mobile device support
- [ ] Threat intelligence feed integration
- [ ] Automated PCAP analysis with AI
- [ ] Zero-day attack detection

## License
MIT License - See LICENSE file for details
