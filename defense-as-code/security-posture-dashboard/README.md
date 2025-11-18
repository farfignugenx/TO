# Personal Security Posture Dashboard

## Overview
A comprehensive security dashboard that aggregates security metrics from your personal computer, provides actionable remediation suggestions, and tracks your security posture over time. Gamification elements motivate maintaining good security hygiene.

## Features
- **Security Score**: Overall security posture rated 0-100
- **Patch Status Monitoring**: Tracks missing security updates
- **Service Analysis**: Shows running services and identifies unnecessary ones
- **Open Port Scanning**: Identifies exposed network ports
- **Startup Item Review**: Lists auto-start programs
- **Credential Health**: Checks password age and credential exposure
- **One-Click Fixes**: Automated remediation for common issues
- **Trend Tracking**: Historical view of security improvements
- **Gamification**: Achievements, streaks, and security challenges
- **Web Dashboard**: Clean, modern interface accessible via browser

## Security Metrics Tracked

### System Security (30 points)
- OS patch level (10 points)
- Antivirus status (5 points)
- Firewall enabled (5 points)
- Disk encryption (5 points)
- Automatic updates (5 points)

### Network Security (20 points)
- Open ports minimal (10 points)
- VPN configured (5 points)
- DNS security (5 points)

### Application Security (20 points)
- Software up-to-date (10 points)
- Unnecessary services disabled (5 points)
- Browser security settings (5 points)

### Credential Security (20 points)
- Password manager installed (10 points)
- No expired passwords (5 points)
- 2FA enabled on critical accounts (5 points)

### Operational Security (10 points)
- Recent security scan (5 points)
- Backup configured (5 points)

## Installation

```bash
pip install -r requirements.txt
python src/security_dashboard.py --init
```

Start the web dashboard:
```bash
python src/security_dashboard.py --serve --port 8080
```

Access at: http://localhost:8080

## Usage

### Generate Security Report
```bash
python src/security_dashboard.py --scan
```

### View Current Score
```bash
python src/security_dashboard.py --score
```

### Run Specific Check
```bash
python src/security_dashboard.py --check patches
python src/security_dashboard.py --check firewall
python src/security_dashboard.py --check ports
```

### Apply Recommended Fixes
```bash
# View recommendations
python src/security_dashboard.py --recommendations

# Apply specific fix
python src/security_dashboard.py --fix update-all
python src/security_dashboard.py --fix enable-firewall
python src/security_dashboard.py --fix close-unused-ports
```

### Historical Tracking
```bash
# View score history
python src/security_dashboard.py --history --days 30

# Export data
python src/security_dashboard.py --export --format json
```

## Dashboard Interface

### Home Screen
```
┌─────────────────────────────────────────────────┐
│  Security Posture Dashboard                     │
├─────────────────────────────────────────────────┤
│                                                 │
│  Overall Score: 78/100  ████████████░░░         │
│  Status: Good (↑ 5 from last week)             │
│                                                 │
│  System Security:     25/30  ████████░░         │
│  Network Security:    18/20  █████████░         │
│  Application Security: 15/20  ███████░░░        │
│  Credential Security:  15/20  ███████░░░        │
│  Operational Security:  5/10  █████░░░░░        │
│                                                 │
└─────────────────────────────────────────────────┘
```

### Recommendations Tab
```
High Priority Issues (5):
  🔴 3 critical OS patches missing
     Fix: sudo apt update && sudo apt upgrade
     Impact: +5 points

  🔴 Port 22 (SSH) exposed to internet
     Fix: Configure firewall rule
     Impact: +3 points

Medium Priority Issues (3):
  🟡 Backup not configured
     Fix: Setup automated backups
     Impact: +5 points
```

## One-Click Fixes

Available automated fixes:
- **Update All Packages**: Runs system package manager
- **Enable Firewall**: Configures UFW/Windows Firewall with safe defaults
- **Close Unused Ports**: Identifies and disables unnecessary listening services
- **Disable Startup Bloat**: Removes unnecessary startup items
- **Configure Backups**: Sets up automated backup solution
- **Install Updates**: Downloads and installs pending updates

```bash
# Interactive mode
python src/security_dashboard.py --fix-interactive

# Apply all safe fixes
python src/security_dashboard.py --fix-all --safe-only
```

## Gamification Features

### Achievements
- 🏆 **Perfect Score**: Achieve 100/100 security score
- 🔥 **7-Day Streak**: Maintain score above 80 for 7 days
- 🛡️ **Patch Champion**: No missing patches for 30 days
- 🔒 **Fort Knox**: All ports secured for 60 days
- 📈 **Improvement Master**: Increase score by 20+ points

### Challenges
- Weekly security challenges with point bonuses
- Community leaderboard (optional, anonymous)
- Share achievements (without exposing sensitive data)

### Progress Tracking
```
Current Streak: 12 days 🔥
Best Streak: 45 days
Total Achievements: 8/20
Security Level: Advanced 💎
```

## API Integration

### REST API
```python
import requests

# Get current score
response = requests.get('http://localhost:8080/api/score')
score = response.json()['score']

# Run scan
requests.post('http://localhost:8080/api/scan')

# Get recommendations
recs = requests.get('http://localhost:8080/api/recommendations')
```

### Programmatic Usage
```python
from security_dashboard import SecurityDashboard

dashboard = SecurityDashboard()
dashboard.run_full_scan()

score = dashboard.get_security_score()
print(f"Security Score: {score['total']}/100")

# Apply fix
dashboard.apply_fix('enable-firewall')
```

## Notifications

### Score Changes
- Alert when score drops below threshold
- Celebrate improvements
- Warning for new vulnerabilities

### Scheduled Reports
- Daily summary email
- Weekly detailed report
- Monthly trend analysis

### Integration Options
- Email (SMTP)
- Slack/Discord webhooks
- Mobile push notifications (via Pushover, ntfy.sh)
- Desktop notifications

## Privacy & Data

- All data stored locally
- No telemetry sent to external servers
- Optional anonymous community leaderboard
- Export/backup your data anytime

## Advanced Features

### Custom Metrics
Add your own security checks:
```yaml
custom_checks:
  - name: "VPN Always On"
    command: "pgrep openvpn"
    points: 5
    remediation: "Start VPN client"
```

### Integration with Security Tools
- Import data from antivirus
- Parse firewall logs
- Analyze IDS/IPS alerts
- Integrate with vulnerability scanners

### Multi-Device Support
- Track multiple computers
- Compare device security postures
- Sync settings across devices

## Command Line Dashboard

For headless servers:
```bash
python src/security_dashboard.py --cli-dashboard
```

```
╔═══════════════════════════════════════════╗
║   Personal Security Posture Dashboard    ║
╠═══════════════════════════════════════════╣
║ Overall Score:        78/100             ║
║ Last Scan:           2024-01-15 10:30    ║
║                                          ║
║ System Security:     ██████████ 25/30   ║
║ Network Security:    █████████  18/20   ║
║ App Security:        ███████    15/20   ║
║ Credential Security: ███████    15/20   ║
║ Operational:         █████       5/10   ║
║                                          ║
║ Recent Changes:                          ║
║ ↑ Firewall enabled          (+5 points) ║
║ ↑ Patches applied           (+3 points) ║
║                                          ║
║ Top Recommendations:                     ║
║ 1. Configure automated backups           ║
║ 2. Enable 2FA on email account          ║
║ 3. Close port 3389 (RDP)                ║
╚═══════════════════════════════════════════╝
```

## Platform Support

- **Linux**: Full support (Ubuntu, Debian, Fedora, Arch)
- **Windows**: Full support (Windows 10/11)
- **macOS**: Full support (macOS 11+)

## Performance

- Scan time: 30-60 seconds
- Memory usage: <100 MB
- CPU usage: Low priority background process
- Storage: <50 MB for historical data

## Roadmap

- [ ] Mobile companion app
- [ ] Cloud sync (optional)
- [ ] AI-powered recommendations
- [ ] Integration with home network security
- [ ] Compliance frameworks (CIS benchmarks)
- [ ] Vulnerability scanning integration
- [ ] Dark web credential monitoring

## License
MIT License - See LICENSE file for details
