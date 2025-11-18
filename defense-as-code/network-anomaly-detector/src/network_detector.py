#!/usr/bin/env python3
"""
Network Traffic Anomaly Detector
ML-based network monitoring and anomaly detection
"""

import argparse
import json
import logging
import os
import sqlite3
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import psutil

try:
    from scapy.all import sniff, IP, TCP, UDP, DNS, ARP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("Warning: scapy not installed. Install with: pip install scapy")

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    print("Warning: scikit-learn not installed. ML features disabled.")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('network_detector.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class NetworkDetector:
    """Main network anomaly detection class"""

    def __init__(self, interface: Optional[str] = None, db_path: str = "network_traffic.db"):
        self.interface = interface or self.get_default_interface()
        self.db_path = db_path
        self.baseline = {}
        self.devices = {}
        self.connection_history = defaultdict(list)
        self.ml_model = None
        self.scaler = None

        self.init_database()
        self.load_baseline()

        if ML_AVAILABLE:
            self.init_ml_models()

    def get_default_interface(self) -> str:
        """Get default network interface"""
        try:
            # Get interface with default route
            stats = psutil.net_if_stats()
            addrs = psutil.net_if_addrs()

            for iface in stats:
                if stats[iface].isup and iface in addrs:
                    # Skip loopback
                    if iface.startswith('lo'):
                        continue
                    return iface

            return list(stats.keys())[0]
        except Exception as e:
            logger.error(f"Error getting default interface: {e}")
            return "eth0"

    def init_database(self):
        """Initialize network traffic database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Connection logs
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                packet_count INTEGER,
                byte_count INTEGER,
                duration_seconds REAL
            )
        ''')

        # Devices
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac_address TEXT UNIQUE,
                ip_address TEXT,
                hostname TEXT,
                device_type TEXT,
                first_seen TIMESTAMP,
                last_seen TIMESTAMP,
                trust_level TEXT
            )
        ''')

        # Anomalies
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS anomalies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detection_time TIMESTAMP,
                anomaly_type TEXT,
                severity TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                description TEXT,
                confidence REAL,
                details TEXT
            )
        ''')

        # Baseline statistics
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS baseline_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                metric_name TEXT,
                metric_value REAL,
                updated_date TIMESTAMP
            )
        ''')

        conn.commit()
        conn.close()
        logger.info("Database initialized successfully")

    def init_ml_models(self):
        """Initialize machine learning models"""
        try:
            # Isolation Forest for anomaly detection
            self.ml_model = IsolationForest(
                contamination=0.1,
                random_state=42,
                n_estimators=100
            )
            self.scaler = StandardScaler()
            logger.info("ML models initialized")
        except Exception as e:
            logger.error(f"Error initializing ML models: {e}")

    def load_baseline(self):
        """Load baseline statistics from database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('SELECT metric_name, metric_value FROM baseline_stats')

            for row in cursor.fetchall():
                metric_name, metric_value = row
                self.baseline[metric_name] = metric_value

            conn.close()
            logger.info(f"Loaded {len(self.baseline)} baseline metrics")
        except Exception as e:
            logger.error(f"Error loading baseline: {e}")

    def save_baseline(self):
        """Save baseline statistics to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        for metric_name, metric_value in self.baseline.items():
            cursor.execute('''
                INSERT OR REPLACE INTO baseline_stats (metric_name, metric_value, updated_date)
                VALUES (?, ?, ?)
            ''', (metric_name, metric_value, datetime.now()))

        conn.commit()
        conn.close()
        logger.info("Baseline saved")

    def packet_callback(self, packet):
        """Callback for each captured packet"""
        try:
            if not packet.haslayer(IP):
                return

            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            protocol = ip_layer.proto

            # Extract ports if TCP/UDP
            src_port = dst_port = 0
            if packet.haslayer(TCP):
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                protocol_name = "TCP"
            elif packet.haslayer(UDP):
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                protocol_name = "UDP"
            else:
                protocol_name = "OTHER"

            # Log connection
            connection = {
                'timestamp': datetime.now(),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'protocol': protocol_name,
                'size': len(packet)
            }

            # Store connection
            self.log_connection(connection)

            # Check for anomalies
            self.check_anomalies(connection)

            # Update device tracking
            self.update_device(src_ip)

        except Exception as e:
            logger.debug(f"Error processing packet: {e}")

    def log_connection(self, connection: Dict):
        """Log connection to database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                INSERT INTO connections
                (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, packet_count, byte_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                connection['timestamp'],
                connection['src_ip'],
                connection['dst_ip'],
                connection['src_port'],
                connection['dst_port'],
                connection['protocol'],
                1,
                connection['size']
            ))

            conn.commit()
            conn.close()
        except Exception as e:
            logger.debug(f"Error logging connection: {e}")

    def update_device(self, ip_address: str):
        """Update device information"""
        if ip_address not in self.devices:
            self.devices[ip_address] = {
                'first_seen': datetime.now(),
                'last_seen': datetime.now(),
                'trust_level': 'unknown'
            }

            # Log new device anomaly
            self.log_anomaly({
                'anomaly_type': 'new_device',
                'severity': 'MEDIUM',
                'src_ip': ip_address,
                'dst_ip': '',
                'description': f'New device detected: {ip_address}',
                'confidence': 1.0
            })
        else:
            self.devices[ip_address]['last_seen'] = datetime.now()

    def check_anomalies(self, connection: Dict):
        """Check for network anomalies"""
        # Check for beaconing (regular periodic connections)
        if self.is_beaconing(connection):
            self.log_anomaly({
                'anomaly_type': 'beaconing',
                'severity': 'HIGH',
                'src_ip': connection['src_ip'],
                'dst_ip': connection['dst_ip'],
                'description': f"Beaconing detected: {connection['src_ip']} → {connection['dst_ip']}",
                'confidence': 0.85
            })

        # Check for port scanning
        if self.is_port_scanning(connection):
            self.log_anomaly({
                'anomaly_type': 'port_scan',
                'severity': 'HIGH',
                'src_ip': connection['src_ip'],
                'dst_ip': connection['dst_ip'],
                'description': f"Port scanning detected from {connection['src_ip']}",
                'confidence': 0.90
            })

        # Check for data exfiltration
        if self.is_data_exfiltration(connection):
            self.log_anomaly({
                'anomaly_type': 'data_exfiltration',
                'severity': 'CRITICAL',
                'src_ip': connection['src_ip'],
                'dst_ip': connection['dst_ip'],
                'description': f"Potential data exfiltration: {connection['src_ip']} → {connection['dst_ip']}",
                'confidence': 0.75
            })

    def is_beaconing(self, connection: Dict) -> bool:
        """Detect beaconing behavior"""
        # Simplified beaconing detection
        # In production, would analyze inter-arrival times using statistical methods
        conn_key = f"{connection['src_ip']}-{connection['dst_ip']}-{connection['dst_port']}"
        self.connection_history[conn_key].append(connection['timestamp'])

        # Keep last 100 connections
        if len(self.connection_history[conn_key]) > 100:
            self.connection_history[conn_key] = self.connection_history[conn_key][-100:]

        # Check if we have enough data
        if len(self.connection_history[conn_key]) < 10:
            return False

        # Calculate inter-arrival times
        times = self.connection_history[conn_key]
        intervals = []
        for i in range(1, len(times)):
            interval = (times[i] - times[i-1]).total_seconds()
            intervals.append(interval)

        # Check for regularity (low variance)
        if len(intervals) > 5:
            mean_interval = sum(intervals) / len(intervals)
            variance = sum((x - mean_interval) ** 2 for x in intervals) / len(intervals)
            std_dev = variance ** 0.5

            # Beaconing typically has low relative standard deviation
            if std_dev / mean_interval < 0.1 and mean_interval > 30:  # Regular connections every 30+ seconds
                return True

        return False

    def is_port_scanning(self, connection: Dict) -> bool:
        """Detect port scanning activity"""
        # Simplified port scan detection
        # In production, would track connection attempts to multiple ports from same source
        return False  # Placeholder

    def is_data_exfiltration(self, connection: Dict) -> bool:
        """Detect potential data exfiltration"""
        # Simplified exfiltration detection
        # In production, would track upload volumes and compare to baseline
        return False  # Placeholder

    def log_anomaly(self, anomaly: Dict):
        """Log detected anomaly"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                INSERT INTO anomalies
                (detection_time, anomaly_type, severity, src_ip, dst_ip, description, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now(),
                anomaly['anomaly_type'],
                anomaly['severity'],
                anomaly['src_ip'],
                anomaly['dst_ip'],
                anomaly['description'],
                anomaly['confidence']
            ))

            conn.commit()
            conn.close()

            logger.warning(f"ANOMALY DETECTED: {anomaly['description']} ({anomaly['severity']})")
        except Exception as e:
            logger.error(f"Error logging anomaly: {e}")

    def start_monitoring(self, duration: Optional[int] = None):
        """Start network monitoring"""
        if not SCAPY_AVAILABLE:
            logger.error("Scapy not available. Cannot start monitoring.")
            return

        logger.info(f"Starting network monitoring on interface: {self.interface}")

        try:
            if duration:
                sniff(iface=self.interface, prn=self.packet_callback, timeout=duration)
            else:
                sniff(iface=self.interface, prn=self.packet_callback)
        except KeyboardInterrupt:
            logger.info("Monitoring stopped by user")
        except Exception as e:
            logger.error(f"Error during monitoring: {e}")

    def create_baseline(self, days: int = 7):
        """Create baseline from historical data"""
        logger.info(f"Creating baseline from last {days} days of data...")

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        since_date = datetime.now() - timedelta(days=days)

        # Calculate baseline metrics
        cursor.execute('''
            SELECT AVG(byte_count), AVG(packet_count)
            FROM connections
            WHERE timestamp > ?
        ''', (since_date,))

        result = cursor.fetchone()
        if result[0]:
            self.baseline['avg_bytes'] = result[0]
            self.baseline['avg_packets'] = result[1]

        # Count unique devices
        cursor.execute('''
            SELECT COUNT(DISTINCT src_ip)
            FROM connections
            WHERE timestamp > ?
        ''', (since_date,))

        self.baseline['unique_devices'] = cursor.fetchone()[0]

        conn.close()

        self.save_baseline()
        logger.info("Baseline created successfully")

    def list_devices(self):
        """List all discovered devices"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            SELECT DISTINCT src_ip, COUNT(*) as connection_count
            FROM connections
            GROUP BY src_ip
            ORDER BY connection_count DESC
        ''')

        print("\n" + "="*60)
        print("DISCOVERED DEVICES")
        print("="*60)

        for row in cursor.fetchall():
            ip, count = row
            print(f"  {ip:<15} - {count} connections")

        print()
        conn.close()

    def generate_report(self, days: int = 30) -> str:
        """Generate network security report"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        since_date = datetime.now() - timedelta(days=days)

        report = f"\n{'='*60}\n"
        report += f"NETWORK ANOMALY DETECTION REPORT\n"
        report += f"Report Period: Last {days} days\n"
        report += f"Generated: {datetime.now()}\n"
        report += f"{'='*60}\n\n"

        # Anomaly summary
        cursor.execute('''
            SELECT anomaly_type, severity, COUNT(*)
            FROM anomalies
            WHERE detection_time > ?
            GROUP BY anomaly_type, severity
        ''', (since_date,))

        report += "ANOMALY SUMMARY:\n"
        report += f"{'-'*60}\n"

        total_anomalies = 0
        for row in cursor.fetchall():
            anom_type, severity, count = row
            report += f"  {anom_type.upper()}: {count} ({severity} severity)\n"
            total_anomalies += count

        report += f"\nTotal Anomalies: {total_anomalies}\n"

        # Device summary
        cursor.execute('''
            SELECT COUNT(DISTINCT src_ip)
            FROM connections
            WHERE timestamp > ?
        ''', (since_date,))

        device_count = cursor.fetchone()[0]
        report += f"\nUnique Devices: {device_count}\n"

        # Traffic volume
        cursor.execute('''
            SELECT SUM(byte_count)
            FROM connections
            WHERE timestamp > ?
        ''', (since_date,))

        total_bytes = cursor.fetchone()[0] or 0
        report += f"Total Traffic: {total_bytes / (1024**3):.2f} GB\n"

        conn.close()
        return report


def main():
    parser = argparse.ArgumentParser(description='Network Traffic Anomaly Detector')
    parser.add_argument('--init', action='store_true', help='Initialize database')
    parser.add_argument('--monitor', action='store_true', help='Start monitoring')
    parser.add_argument('--interface', type=str, help='Network interface to monitor')
    parser.add_argument('--duration', type=int, help='Monitoring duration in seconds')
    parser.add_argument('--baseline', action='store_true', help='Create baseline')
    parser.add_argument('--days', type=int, default=7, help='Days for baseline/report')
    parser.add_argument('--list-devices', action='store_true', help='List discovered devices')
    parser.add_argument('--report', action='store_true', help='Generate report')
    parser.add_argument('--list-interfaces', action='store_true', help='List available interfaces')

    args = parser.parse_args()

    if args.list_interfaces:
        print("\nAvailable Network Interfaces:")
        for iface, addrs in psutil.net_if_addrs().items():
            print(f"  - {iface}")
        return

    detector = NetworkDetector(interface=args.interface)

    if args.init:
        logger.info("Database initialized")

    if args.baseline:
        detector.create_baseline(days=args.days)

    if args.monitor:
        if not SCAPY_AVAILABLE:
            print("Error: Scapy is required for monitoring. Install with: pip install scapy")
            print("Note: You may need root/admin privileges for packet capture.")
            return
        detector.start_monitoring(duration=args.duration)

    if args.list_devices:
        detector.list_devices()

    if args.report:
        report = detector.generate_report(days=args.days)
        print(report)

    if not any([args.init, args.baseline, args.monitor, args.list_devices,
                args.report, args.list_interfaces]):
        parser.print_help()


if __name__ == '__main__':
    main()
