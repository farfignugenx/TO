#!/usr/bin/env python3
"""
Automated Threat Hunt Pipeline
Ingests threat intelligence and hunts for IoCs on local system
"""

import argparse
import hashlib
import json
import logging
import os
import sqlite3
import requests
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Set
import yaml

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('threat_hunt.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class ThreatIntelligenceFeed:
    """Manages threat intelligence feed ingestion"""

    def __init__(self, config_path: str = "config/feeds.yaml"):
        self.config_path = config_path
        self.feeds = []
        self.iocs = {
            'hashes': set(),
            'ips': set(),
            'domains': set(),
            'urls': set(),
            'file_paths': set()
        }
        self.load_config()

    def load_config(self):
        """Load feed configuration"""
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r') as f:
                    config = yaml.safe_load(f)
                    self.feeds = config.get('feeds', [])
                logger.info(f"Loaded {len(self.feeds)} threat intelligence feeds")
        except Exception as e:
            logger.error(f"Error loading feed configuration: {e}")

    def update_feeds(self) -> Dict[str, int]:
        """Update all threat intelligence feeds"""
        stats = {'total': 0, 'hashes': 0, 'ips': 0, 'domains': 0}

        for feed in self.feeds:
            if not feed.get('enabled', True):
                continue

            try:
                logger.info(f"Updating feed: {feed['name']}")
                feed_type = feed.get('type', 'json')

                if feed_type == 'json':
                    self._update_json_feed(feed)
                elif feed_type == 'csv':
                    self._update_csv_feed(feed)
                elif feed_type == 'otx':
                    self._update_otx_feed(feed)
                elif feed_type == 'cisa_kev':
                    self._update_cisa_kev_feed(feed)
                elif feed_type == 'abusech':
                    self._update_abusech_feed(feed)

            except Exception as e:
                logger.error(f"Error updating feed {feed['name']}: {e}")

        stats['hashes'] = len(self.iocs['hashes'])
        stats['ips'] = len(self.iocs['ips'])
        stats['domains'] = len(self.iocs['domains'])
        stats['total'] = sum([len(v) for v in self.iocs.values()])

        logger.info(f"Feed update complete: {stats['total']} total IoCs")
        return stats

    def _update_json_feed(self, feed: Dict):
        """Update generic JSON feed"""
        try:
            headers = {}
            if 'api_key' in feed:
                headers['X-API-Key'] = feed['api_key']

            response = requests.get(feed['url'], headers=headers, timeout=30)
            response.raise_for_status()

            data = response.json()
            # Extract IoCs based on feed structure
            # This is a simplified example
            if isinstance(data, list):
                for item in data:
                    self._extract_iocs_from_item(item)
            elif isinstance(data, dict):
                self._extract_iocs_from_item(data)

        except Exception as e:
            logger.error(f"Error updating JSON feed: {e}")

    def _update_otx_feed(self, feed: Dict):
        """Update AlienVault OTX feed"""
        try:
            headers = {'X-OTX-API-KEY': feed.get('api_key', '')}
            response = requests.get(feed['url'], headers=headers, timeout=30)
            response.raise_for_status()

            data = response.json()
            for pulse in data.get('results', []):
                for indicator in pulse.get('indicators', []):
                    ioc_type = indicator.get('type')
                    value = indicator.get('indicator')

                    if ioc_type == 'FileHash-MD5' or ioc_type == 'FileHash-SHA1' or ioc_type == 'FileHash-SHA256':
                        self.iocs['hashes'].add(value.lower())
                    elif ioc_type == 'IPv4' or ioc_type == 'IPv6':
                        self.iocs['ips'].add(value)
                    elif ioc_type == 'domain' or ioc_type == 'hostname':
                        self.iocs['domains'].add(value.lower())
                    elif ioc_type == 'URL':
                        self.iocs['urls'].add(value)

        except Exception as e:
            logger.error(f"Error updating OTX feed: {e}")

    def _update_cisa_kev_feed(self, feed: Dict):
        """Update CISA Known Exploited Vulnerabilities feed"""
        try:
            response = requests.get(feed['url'], timeout=30)
            response.raise_for_status()

            data = response.json()
            # CISA KEV contains CVE information, not direct IoCs
            # This would be used to check installed software versions
            logger.info(f"CISA KEV: {len(data.get('vulnerabilities', []))} known exploited vulnerabilities")

        except Exception as e:
            logger.error(f"Error updating CISA KEV feed: {e}")

    def _update_abusech_feed(self, feed: Dict):
        """Update abuse.ch feeds (URLhaus, MalwareBazaar, ThreatFox)"""
        try:
            response = requests.get(feed['url'], timeout=30)
            response.raise_for_status()

            # abuse.ch typically provides CSV format
            lines = response.text.split('\n')
            for line in lines:
                if line.startswith('#') or not line.strip():
                    continue

                parts = line.split(',')
                if len(parts) > 0:
                    # First column is typically the IoC
                    ioc = parts[0].strip('"').strip()
                    if len(ioc) == 32 or len(ioc) == 40 or len(ioc) == 64:
                        self.iocs['hashes'].add(ioc.lower())
                    elif '.' in ioc and not ioc.replace('.', '').isdigit():
                        self.iocs['domains'].add(ioc.lower())

        except Exception as e:
            logger.error(f"Error updating abuse.ch feed: {e}")

    def _extract_iocs_from_item(self, item: Dict):
        """Extract IoCs from a generic item"""
        # Look for common IoC field names
        for key, value in item.items():
            if isinstance(value, str):
                key_lower = key.lower()
                if 'hash' in key_lower or 'md5' in key_lower or 'sha' in key_lower:
                    if len(value) in [32, 40, 64]:
                        self.iocs['hashes'].add(value.lower())
                elif 'ip' in key_lower or 'address' in key_lower:
                    self.iocs['ips'].add(value)
                elif 'domain' in key_lower or 'hostname' in key_lower:
                    self.iocs['domains'].add(value.lower())
                elif 'url' in key_lower:
                    self.iocs['urls'].add(value)

    def save_iocs(self, db_path: str = "threat_intel.db"):
        """Save IoCs to database"""
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_type TEXT,
                ioc_value TEXT UNIQUE,
                source TEXT,
                added_date TIMESTAMP,
                last_seen TIMESTAMP
            )
        ''')

        for ioc_type, values in self.iocs.items():
            for value in values:
                cursor.execute('''
                    INSERT OR REPLACE INTO iocs (ioc_type, ioc_value, source, added_date, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                ''', (ioc_type, value, 'threat_feed', datetime.now(), datetime.now()))

        conn.commit()
        conn.close()
        logger.info(f"Saved {sum([len(v) for v in self.iocs.values()])} IoCs to database")


class ThreatHunter:
    """Main threat hunting engine"""

    def __init__(self, db_path: str = "threat_intel.db"):
        self.db_path = db_path
        self.feed_manager = ThreatIntelligenceFeed()
        self.init_database()

    def init_database(self):
        """Initialize threat hunting database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS hunt_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hunt_date TIMESTAMP,
                ioc_type TEXT,
                ioc_value TEXT,
                matched_location TEXT,
                severity TEXT,
                description TEXT,
                action_taken TEXT
            )
        ''')

        conn.commit()
        conn.close()

    def calculate_file_hash(self, file_path: str, algorithm: str = 'sha256') -> str:
        """Calculate hash of a file"""
        try:
            hash_obj = hashlib.new(algorithm)
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    hash_obj.update(chunk)
            return hash_obj.hexdigest()
        except Exception as e:
            logger.debug(f"Error hashing {file_path}: {e}")
            return None

    def hunt_files(self, search_paths: List[str] = None) -> List[Dict]:
        """Hunt for malicious files by hash"""
        if search_paths is None:
            # Default search paths
            if os.name == 'nt':  # Windows
                search_paths = ['C:\\Users', 'C:\\Windows\\Temp', 'C:\\Temp']
            else:  # Linux/Mac
                search_paths = ['/home', '/tmp', '/var/tmp']

        matches = []
        malicious_hashes = self.feed_manager.iocs['hashes']

        logger.info(f"Starting file hunt in {len(search_paths)} locations")

        for search_path in search_paths:
            if not os.path.exists(search_path):
                continue

            for root, dirs, files in os.walk(search_path):
                for file in files:
                    # Skip non-executable files for performance
                    if not file.endswith(('.exe', '.dll', '.so', '.dylib', '.sh', '.bat', '.ps1')):
                        continue

                    file_path = os.path.join(root, file)
                    try:
                        file_hash = self.calculate_file_hash(file_path)
                        if file_hash and file_hash.lower() in malicious_hashes:
                            match = {
                                'type': 'file_hash',
                                'hash': file_hash,
                                'location': file_path,
                                'severity': 'HIGH',
                                'description': 'Malicious file detected'
                            }
                            matches.append(match)
                            self.log_match(match)
                            logger.warning(f"THREAT FOUND: {file_path} ({file_hash})")

                    except (PermissionError, OSError):
                        continue

        logger.info(f"File hunt complete. Found {len(matches)} matches")
        return matches

    def hunt_network(self) -> List[Dict]:
        """Hunt for malicious network indicators"""
        matches = []
        malicious_ips = self.feed_manager.iocs['ips']
        malicious_domains = self.feed_manager.iocs['domains']

        logger.info("Starting network hunt")

        # Check active connections
        try:
            import psutil
            for conn in psutil.net_connections(kind='inet'):
                if conn.raddr:
                    remote_ip = conn.raddr.ip
                    if remote_ip in malicious_ips:
                        match = {
                            'type': 'network_ip',
                            'ip': remote_ip,
                            'port': conn.raddr.port,
                            'severity': 'HIGH',
                            'description': 'Connection to known malicious IP'
                        }
                        matches.append(match)
                        self.log_match(match)
                        logger.warning(f"THREAT FOUND: Connection to {remote_ip}:{conn.raddr.port}")

        except Exception as e:
            logger.error(f"Error hunting network connections: {e}")

        logger.info(f"Network hunt complete. Found {len(matches)} matches")
        return matches

    def log_match(self, match: Dict):
        """Log threat match to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO hunt_results
            (hunt_date, ioc_type, ioc_value, matched_location, severity, description)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (
            datetime.now(),
            match['type'],
            match.get('hash') or match.get('ip', ''),
            match.get('location', ''),
            match['severity'],
            match['description']
        ))

        conn.commit()
        conn.close()

    def generate_report(self, days: int = 30) -> str:
        """Generate threat hunting report"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        since_date = datetime.now() - timedelta(days=days)

        cursor.execute('''
            SELECT ioc_type, severity, COUNT(*)
            FROM hunt_results
            WHERE hunt_date > ?
            GROUP BY ioc_type, severity
        ''', (since_date,))

        report = f"\n{'='*60}\n"
        report += f"THREAT HUNT REPORT\n"
        report += f"Report Period: Last {days} days\n"
        report += f"Generated: {datetime.now()}\n"
        report += f"{'='*60}\n\n"

        report += "THREAT SUMMARY:\n"
        report += f"{'-'*60}\n"

        total_threats = 0
        for row in cursor.fetchall():
            ioc_type, severity, count = row
            report += f"  {ioc_type.upper()}: {count} ({severity} severity)\n"
            total_threats += count

        report += f"\nTotal Threats Found: {total_threats}\n"

        # Recent threats
        cursor.execute('''
            SELECT hunt_date, ioc_type, ioc_value, matched_location, severity
            FROM hunt_results
            WHERE hunt_date > ?
            ORDER BY hunt_date DESC
            LIMIT 10
        ''', (since_date,))

        report += f"\nRECENT THREATS:\n"
        report += f"{'-'*60}\n"

        for row in cursor.fetchall():
            hunt_date, ioc_type, ioc_value, location, severity = row
            report += f"  [{severity}] {hunt_date}\n"
            report += f"    Type: {ioc_type}\n"
            report += f"    Value: {ioc_value}\n"
            report += f"    Location: {location}\n\n"

        conn.close()
        return report


def main():
    parser = argparse.ArgumentParser(description='Automated Threat Hunt Pipeline')
    parser.add_argument('--init', action='store_true', help='Initialize database')
    parser.add_argument('--update-feeds', action='store_true', help='Update threat intelligence feeds')
    parser.add_argument('--hunt-all', action='store_true', help='Run full system hunt')
    parser.add_argument('--hunt-files', action='store_true', help='Hunt files only')
    parser.add_argument('--hunt-network', action='store_true', help='Hunt network only')
    parser.add_argument('--report', action='store_true', help='Generate report')
    parser.add_argument('--days', type=int, default=30, help='Days for report')

    args = parser.parse_args()

    hunter = ThreatHunter()

    if args.init:
        logger.info("Database initialized")

    if args.update_feeds:
        stats = hunter.feed_manager.update_feeds()
        hunter.feed_manager.save_iocs(hunter.db_path)
        logger.info(f"Feeds updated: {stats}")

    if args.hunt_all or args.hunt_files:
        hunter.hunt_files()

    if args.hunt_all or args.hunt_network:
        hunter.hunt_network()

    if args.report:
        report = hunter.generate_report(days=args.days)
        print(report)

    if not any([args.init, args.update_feeds, args.hunt_all, args.hunt_files,
                args.hunt_network, args.report]):
        parser.print_help()


if __name__ == '__main__':
    main()
