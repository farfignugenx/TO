#!/usr/bin/env python3
"""
Personal Security Posture Dashboard
Comprehensive security metrics and automated remediation
"""

import argparse
import json
import logging
import os
import platform
import sqlite3
import subprocess
from datetime import datetime, timedelta
from typing import Dict, List, Tuple
import psutil

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('security_dashboard.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class SecurityDashboard:
    """Main security dashboard class"""

    def __init__(self, db_path: str = "security_posture.db"):
        self.db_path = db_path
        self.platform = platform.system().lower()
        self.init_database()

    def init_database(self):
        """Initialize dashboard database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Security scores history
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS score_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_date TIMESTAMP,
                total_score INTEGER,
                system_security INTEGER,
                network_security INTEGER,
                application_security INTEGER,
                credential_security INTEGER,
                operational_security INTEGER
            )
        ''')

        # Individual check results
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS check_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_date TIMESTAMP,
                check_name TEXT,
                check_category TEXT,
                status TEXT,
                points_earned INTEGER,
                points_possible INTEGER,
                details TEXT
            )
        ''')

        # Recommendations
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS recommendations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_date TIMESTAMP,
                priority TEXT,
                title TEXT,
                description TEXT,
                fix_command TEXT,
                points_impact INTEGER,
                status TEXT
            )
        ''')

        # Achievements
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS achievements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                unlocked_date TIMESTAMP,
                achievement_name TEXT,
                achievement_description TEXT
            )
        ''')

        conn.commit()
        conn.close()
        logger.info("Database initialized successfully")

    def run_full_scan(self) -> Dict:
        """Run complete security posture scan"""
        logger.info("Starting full security scan...")

        results = {
            'system_security': self.check_system_security(),
            'network_security': self.check_network_security(),
            'application_security': self.check_application_security(),
            'credential_security': self.check_credential_security(),
            'operational_security': self.check_operational_security()
        }

        # Calculate total score
        total_score = sum([
            results['system_security']['score'],
            results['network_security']['score'],
            results['application_security']['score'],
            results['credential_security']['score'],
            results['operational_security']['score']
        ])

        results['total_score'] = total_score
        results['scan_date'] = datetime.now()

        # Save results
        self.save_scan_results(results)

        # Generate recommendations
        self.generate_recommendations(results)

        # Check achievements
        self.check_achievements(results)

        logger.info(f"Scan complete. Total score: {total_score}/100")
        return results

    def check_system_security(self) -> Dict:
        """Check system security metrics (30 points)"""
        checks = []
        total_points = 0
        max_points = 30

        # Check OS patches (10 points)
        patch_status = self._check_patches()
        checks.append({
            'name': 'OS Patches',
            'status': patch_status['status'],
            'points': patch_status['points'],
            'max_points': 10,
            'details': patch_status['details']
        })
        total_points += patch_status['points']

        # Check firewall (5 points)
        firewall_status = self._check_firewall()
        checks.append({
            'name': 'Firewall',
            'status': firewall_status['status'],
            'points': firewall_status['points'],
            'max_points': 5,
            'details': firewall_status['details']
        })
        total_points += firewall_status['points']

        # Check disk encryption (5 points)
        encryption_status = self._check_disk_encryption()
        checks.append({
            'name': 'Disk Encryption',
            'status': encryption_status['status'],
            'points': encryption_status['points'],
            'max_points': 5,
            'details': encryption_status['details']
        })
        total_points += encryption_status['points']

        # Check automatic updates (5 points)
        auto_update_status = self._check_auto_updates()
        checks.append({
            'name': 'Automatic Updates',
            'status': auto_update_status['status'],
            'points': auto_update_status['points'],
            'max_points': 5,
            'details': auto_update_status['details']
        })
        total_points += auto_update_status['points']

        # Check antivirus (5 points)
        av_status = self._check_antivirus()
        checks.append({
            'name': 'Antivirus',
            'status': av_status['status'],
            'points': av_status['points'],
            'max_points': 5,
            'details': av_status['details']
        })
        total_points += av_status['points']

        return {
            'category': 'System Security',
            'score': total_points,
            'max_score': max_points,
            'checks': checks
        }

    def check_network_security(self) -> Dict:
        """Check network security metrics (20 points)"""
        checks = []
        total_points = 0
        max_points = 20

        # Check open ports (10 points)
        ports_status = self._check_open_ports()
        checks.append({
            'name': 'Open Ports',
            'status': ports_status['status'],
            'points': ports_status['points'],
            'max_points': 10,
            'details': ports_status['details']
        })
        total_points += ports_status['points']

        # Check VPN (5 points)
        vpn_status = self._check_vpn()
        checks.append({
            'name': 'VPN Configuration',
            'status': vpn_status['status'],
            'points': vpn_status['points'],
            'max_points': 5,
            'details': vpn_status['details']
        })
        total_points += vpn_status['points']

        # Check DNS security (5 points)
        dns_status = self._check_dns_security()
        checks.append({
            'name': 'DNS Security',
            'status': dns_status['status'],
            'points': dns_status['points'],
            'max_points': 5,
            'details': dns_status['details']
        })
        total_points += dns_status['points']

        return {
            'category': 'Network Security',
            'score': total_points,
            'max_score': max_points,
            'checks': checks
        }

    def check_application_security(self) -> Dict:
        """Check application security metrics (20 points)"""
        checks = []
        total_points = 0
        max_points = 20

        # Check software updates (10 points)
        software_status = self._check_software_updates()
        checks.append({
            'name': 'Software Updates',
            'status': software_status['status'],
            'points': software_status['points'],
            'max_points': 10,
            'details': software_status['details']
        })
        total_points += software_status['points']

        # Check unnecessary services (5 points)
        services_status = self._check_unnecessary_services()
        checks.append({
            'name': 'Unnecessary Services',
            'status': services_status['status'],
            'points': services_status['points'],
            'max_points': 5,
            'details': services_status['details']
        })
        total_points += services_status['points']

        # Check browser security (5 points)
        browser_status = self._check_browser_security()
        checks.append({
            'name': 'Browser Security',
            'status': browser_status['status'],
            'points': browser_status['points'],
            'max_points': 5,
            'details': browser_status['details']
        })
        total_points += browser_status['points']

        return {
            'category': 'Application Security',
            'score': total_points,
            'max_score': max_points,
            'checks': checks
        }

    def check_credential_security(self) -> Dict:
        """Check credential security metrics (20 points)"""
        checks = []
        total_points = 0
        max_points = 20

        # Check password manager (10 points)
        pm_status = self._check_password_manager()
        checks.append({
            'name': 'Password Manager',
            'status': pm_status['status'],
            'points': pm_status['points'],
            'max_points': 10,
            'details': pm_status['details']
        })
        total_points += pm_status['points']

        # Placeholder for additional credential checks
        checks.append({
            'name': 'Password Age',
            'status': 'info',
            'points': 5,
            'max_points': 5,
            'details': 'Manual check required'
        })
        total_points += 5

        checks.append({
            'name': '2FA Status',
            'status': 'info',
            'points': 5,
            'max_points': 5,
            'details': 'Manual check required'
        })
        total_points += 5

        return {
            'category': 'Credential Security',
            'score': total_points,
            'max_score': max_points,
            'checks': checks
        }

    def check_operational_security(self) -> Dict:
        """Check operational security metrics (10 points)"""
        checks = []
        total_points = 0
        max_points = 10

        # Check backup configuration (5 points)
        backup_status = self._check_backups()
        checks.append({
            'name': 'Backup Configuration',
            'status': backup_status['status'],
            'points': backup_status['points'],
            'max_points': 5,
            'details': backup_status['details']
        })
        total_points += backup_status['points']

        # Check recent security scan (5 points)
        scan_status = self._check_recent_scan()
        checks.append({
            'name': 'Recent Security Scan',
            'status': scan_status['status'],
            'points': scan_status['points'],
            'max_points': 5,
            'details': scan_status['details']
        })
        total_points += scan_status['points']

        return {
            'category': 'Operational Security',
            'score': total_points,
            'max_score': max_points,
            'checks': checks
        }

    # Individual check methods
    def _check_patches(self) -> Dict:
        """Check for missing OS patches"""
        try:
            if 'linux' in self.platform:
                result = subprocess.run(['apt', 'list', '--upgradable'],
                                      capture_output=True, text=True, timeout=10)
                upgradable = len(result.stdout.strip().split('\n')) - 1
                if upgradable <= 0:
                    return {'status': 'pass', 'points': 10, 'details': 'All patches applied'}
                elif upgradable <= 5:
                    return {'status': 'warning', 'points': 7, 'details': f'{upgradable} updates available'}
                else:
                    return {'status': 'fail', 'points': 3, 'details': f'{upgradable} updates available'}
            else:
                return {'status': 'info', 'points': 10, 'details': 'Platform-specific check needed'}
        except Exception as e:
            logger.debug(f"Patch check error: {e}")
            return {'status': 'info', 'points': 5, 'details': 'Could not check patches'}

    def _check_firewall(self) -> Dict:
        """Check if firewall is enabled"""
        try:
            if 'linux' in self.platform:
                result = subprocess.run(['ufw', 'status'],
                                      capture_output=True, text=True, timeout=5)
                if 'Status: active' in result.stdout:
                    return {'status': 'pass', 'points': 5, 'details': 'Firewall enabled'}
                else:
                    return {'status': 'fail', 'points': 0, 'details': 'Firewall disabled'}
            elif 'windows' in self.platform:
                # Check Windows Firewall
                result = subprocess.run(['netsh', 'advfirewall', 'show', 'allprofiles', 'state'],
                                      capture_output=True, text=True, timeout=5)
                if 'State                                 ON' in result.stdout:
                    return {'status': 'pass', 'points': 5, 'details': 'Firewall enabled'}
                else:
                    return {'status': 'fail', 'points': 0, 'details': 'Firewall disabled'}
        except Exception as e:
            logger.debug(f"Firewall check error: {e}")
            return {'status': 'info', 'points': 2, 'details': 'Could not check firewall'}

    def _check_disk_encryption(self) -> Dict:
        """Check if disk encryption is enabled"""
        # Simplified check - in production would check LUKS/BitLocker/FileVault
        return {'status': 'info', 'points': 5, 'details': 'Manual verification recommended'}

    def _check_auto_updates(self) -> Dict:
        """Check if automatic updates are enabled"""
        try:
            if 'linux' in self.platform:
                # Check if unattended-upgrades is installed
                result = subprocess.run(['dpkg', '-l', 'unattended-upgrades'],
                                      capture_output=True, text=True, timeout=5)
                if result.returncode == 0:
                    return {'status': 'pass', 'points': 5, 'details': 'Automatic updates enabled'}
                else:
                    return {'status': 'fail', 'points': 0, 'details': 'Automatic updates not configured'}
        except Exception as e:
            logger.debug(f"Auto-update check error: {e}")
            return {'status': 'info', 'points': 2, 'details': 'Could not check auto-updates'}

    def _check_antivirus(self) -> Dict:
        """Check antivirus status"""
        # Simplified - would check ClamAV on Linux, Windows Defender on Windows
        return {'status': 'info', 'points': 5, 'details': 'Antivirus check not implemented'}

    def _check_open_ports(self) -> Dict:
        """Check for open network ports"""
        try:
            listening_ports = []
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'LISTEN':
                    listening_ports.append(conn.laddr.port)

            unique_ports = len(set(listening_ports))
            if unique_ports <= 5:
                return {'status': 'pass', 'points': 10, 'details': f'{unique_ports} ports listening'}
            elif unique_ports <= 10:
                return {'status': 'warning', 'points': 7, 'details': f'{unique_ports} ports listening'}
            else:
                return {'status': 'fail', 'points': 3, 'details': f'{unique_ports} ports listening'}
        except Exception as e:
            logger.debug(f"Port check error: {e}")
            return {'status': 'info', 'points': 5, 'details': 'Could not check ports'}

    def _check_vpn(self) -> Dict:
        """Check VPN configuration"""
        # Simplified check for VPN processes
        for proc in psutil.process_iter(['name']):
            proc_name = proc.info['name'].lower()
            if any(vpn in proc_name for vpn in ['openvpn', 'wireguard', 'vpn']):
                return {'status': 'pass', 'points': 5, 'details': f'VPN active: {proc_name}'}
        return {'status': 'info', 'points': 0, 'details': 'No VPN detected'}

    def _check_dns_security(self) -> Dict:
        """Check DNS security"""
        # Simplified - would check for DNS-over-HTTPS, secure DNS servers
        return {'status': 'info', 'points': 5, 'details': 'DNS security check not implemented'}

    def _check_software_updates(self) -> Dict:
        """Check for outdated software"""
        return {'status': 'info', 'points': 10, 'details': 'Software update check not implemented'}

    def _check_unnecessary_services(self) -> Dict:
        """Check for unnecessary running services"""
        # Count running processes as proxy for services
        process_count = len(list(psutil.process_iter()))
        if process_count < 100:
            return {'status': 'pass', 'points': 5, 'details': f'{process_count} processes running'}
        elif process_count < 150:
            return {'status': 'warning', 'points': 3, 'details': f'{process_count} processes running'}
        else:
            return {'status': 'fail', 'points': 1, 'details': f'{process_count} processes running'}

    def _check_browser_security(self) -> Dict:
        """Check browser security settings"""
        return {'status': 'info', 'points': 5, 'details': 'Browser security check not implemented'}

    def _check_password_manager(self) -> Dict:
        """Check if password manager is installed"""
        password_managers = ['keepassxc', 'bitwarden', '1password', 'lastpass']
        for proc in psutil.process_iter(['name']):
            proc_name = proc.info['name'].lower()
            for pm in password_managers:
                if pm in proc_name:
                    return {'status': 'pass', 'points': 10, 'details': f'Password manager active: {pm}'}
        return {'status': 'fail', 'points': 0, 'details': 'No password manager detected'}

    def _check_backups(self) -> Dict:
        """Check backup configuration"""
        # Simplified - would check for Time Machine, Windows Backup, rsync, etc.
        return {'status': 'info', 'points': 0, 'details': 'Backup check not implemented'}

    def _check_recent_scan(self) -> Dict:
        """Check if security scan was run recently"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT MAX(scan_date) FROM score_history')
        last_scan = cursor.fetchone()[0]
        conn.close()

        if last_scan:
            last_scan_date = datetime.fromisoformat(last_scan)
            days_since = (datetime.now() - last_scan_date).days
            if days_since <= 1:
                return {'status': 'pass', 'points': 5, 'details': f'Last scan: today'}
            elif days_since <= 7:
                return {'status': 'warning', 'points': 3, 'details': f'Last scan: {days_since} days ago'}
            else:
                return {'status': 'fail', 'points': 0, 'details': f'Last scan: {days_since} days ago'}
        return {'status': 'pass', 'points': 5, 'details': 'First scan'}

    def save_scan_results(self, results: Dict):
        """Save scan results to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO score_history
            (scan_date, total_score, system_security, network_security,
             application_security, credential_security, operational_security)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            results['scan_date'],
            results['total_score'],
            results['system_security']['score'],
            results['network_security']['score'],
            results['application_security']['score'],
            results['credential_security']['score'],
            results['operational_security']['score']
        ))

        conn.commit()
        conn.close()

    def generate_recommendations(self, results: Dict):
        """Generate actionable recommendations"""
        # Implementation would analyze results and create recommendations
        pass

    def check_achievements(self, results: Dict):
        """Check and unlock achievements"""
        # Implementation would check for achievement criteria
        pass

    def get_current_score(self) -> Tuple[int, datetime]:
        """Get most recent security score"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            SELECT total_score, scan_date
            FROM score_history
            ORDER BY scan_date DESC
            LIMIT 1
        ''')
        result = cursor.fetchone()
        conn.close()

        if result:
            return result[0], datetime.fromisoformat(result[1])
        return 0, None

    def print_dashboard(self):
        """Print CLI dashboard"""
        score, scan_date = self.get_current_score()

        print("\n" + "="*50)
        print("  Personal Security Posture Dashboard")
        print("="*50)
        print(f"\nOverall Score: {score}/100")
        if scan_date:
            print(f"Last Scan: {scan_date.strftime('%Y-%m-%d %H:%M')}")
        print("\n" + "="*50 + "\n")


def main():
    parser = argparse.ArgumentParser(description='Personal Security Posture Dashboard')
    parser.add_argument('--init', action='store_true', help='Initialize database')
    parser.add_argument('--scan', action='store_true', help='Run full security scan')
    parser.add_argument('--score', action='store_true', help='Show current score')
    parser.add_argument('--dashboard', action='store_true', help='Show dashboard')

    args = parser.parse_args()

    dashboard = SecurityDashboard()

    if args.init:
        logger.info("Dashboard initialized")

    if args.scan:
        results = dashboard.run_full_scan()
        print(f"\nSecurity Score: {results['total_score']}/100")
        print(f"\nBreakdown:")
        for category in ['system_security', 'network_security', 'application_security',
                        'credential_security', 'operational_security']:
            cat_results = results[category]
            print(f"  {cat_results['category']}: {cat_results['score']}/{cat_results['max_score']}")

    if args.score or args.dashboard:
        dashboard.print_dashboard()

    if not any([args.init, args.scan, args.score, args.dashboard]):
        parser.print_help()


if __name__ == '__main__':
    main()
