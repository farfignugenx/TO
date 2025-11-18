#!/usr/bin/env python3
"""
Personal Behavioral Baseline Monitor
Learns normal user behavior and detects anomalies
"""

import argparse
import json
import logging
import os
import psutil
import sqlite3
import statistics
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Tuple
import hashlib

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('baseline_monitor.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class BaselineMonitor:
    """Main class for behavioral baseline monitoring"""

    def __init__(self, db_path: str = "baseline.db"):
        self.db_path = db_path
        self.baseline_complete = False
        self.init_database()

    def init_database(self):
        """Initialize SQLite database for baseline storage"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # File access patterns table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS file_access (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT,
                access_time TIMESTAMP,
                access_type TEXT,
                process_name TEXT
            )
        ''')

        # Login patterns table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS login_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                login_time TIMESTAMP,
                logout_time TIMESTAMP,
                duration_minutes INTEGER
            )
        ''')

        # Network connections table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS network_connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP,
                remote_ip TEXT,
                remote_port INTEGER,
                process_name TEXT,
                connection_state TEXT
            )
        ''')

        # Process behavior table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS process_behavior (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP,
                process_name TEXT,
                cpu_percent REAL,
                memory_mb REAL,
                num_threads INTEGER
            )
        ''')

        # Anomalies table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS anomalies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP,
                anomaly_type TEXT,
                severity TEXT,
                description TEXT,
                details TEXT
            )
        ''')

        conn.commit()
        conn.close()
        logger.info("Database initialized successfully")

    def collect_login_data(self):
        """Collect current login session data"""
        try:
            boot_time = datetime.fromtimestamp(psutil.boot_time())
            current_time = datetime.now()

            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO login_events (login_time, logout_time, duration_minutes)
                VALUES (?, ?, ?)
            ''', (boot_time, current_time, (current_time - boot_time).seconds // 60))
            conn.commit()
            conn.close()

            logger.info(f"Login data collected: {boot_time}")
        except Exception as e:
            logger.error(f"Error collecting login data: {e}")

    def collect_network_data(self):
        """Collect current network connection data"""
        try:
            connections = psutil.net_connections(kind='inet')
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            for connection in connections:
                if connection.raddr:  # Only external connections
                    try:
                        process = psutil.Process(connection.pid) if connection.pid else None
                        process_name = process.name() if process else "unknown"

                        cursor.execute('''
                            INSERT INTO network_connections
                            (timestamp, remote_ip, remote_port, process_name, connection_state)
                            VALUES (?, ?, ?, ?, ?)
                        ''', (
                            datetime.now(),
                            connection.raddr.ip,
                            connection.raddr.port,
                            process_name,
                            connection.status
                        ))
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue

            conn.commit()
            conn.close()
            logger.info(f"Network data collected: {len(connections)} connections")
        except Exception as e:
            logger.error(f"Error collecting network data: {e}")

    def collect_process_data(self):
        """Collect current process behavior data"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            for proc in psutil.process_iter(['name', 'cpu_percent', 'memory_info', 'num_threads']):
                try:
                    pinfo = proc.info
                    cursor.execute('''
                        INSERT INTO process_behavior
                        (timestamp, process_name, cpu_percent, memory_mb, num_threads)
                        VALUES (?, ?, ?, ?, ?)
                    ''', (
                        datetime.now(),
                        pinfo['name'],
                        pinfo['cpu_percent'] or 0.0,
                        pinfo['memory_info'].rss / 1024 / 1024 if pinfo['memory_info'] else 0.0,
                        pinfo['num_threads'] or 0
                    ))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

            conn.commit()
            conn.close()
            logger.info("Process data collected")
        except Exception as e:
            logger.error(f"Error collecting process data: {e}")

    def calculate_baseline_stats(self) -> Dict:
        """Calculate statistical baseline from collected data"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        baseline = {
            'login_hours': self._calculate_login_hour_stats(cursor),
            'network_ips': self._calculate_network_baseline(cursor),
            'process_baseline': self._calculate_process_baseline(cursor)
        }

        conn.close()
        return baseline

    def _calculate_login_hour_stats(self, cursor) -> Dict:
        """Calculate normal login hour patterns"""
        cursor.execute('SELECT login_time FROM login_events')
        login_times = [datetime.fromisoformat(row[0]) for row in cursor.fetchall()]

        if len(login_times) < 2:
            return {'mean_hour': None, 'std_hour': None}

        hours = [lt.hour for lt in login_times]
        return {
            'mean_hour': statistics.mean(hours),
            'std_hour': statistics.stdev(hours) if len(hours) > 1 else 0,
            'typical_hours': hours
        }

    def _calculate_network_baseline(self, cursor) -> Dict:
        """Calculate baseline network connection patterns"""
        cursor.execute('SELECT DISTINCT remote_ip, process_name FROM network_connections')
        known_ips = {}
        for row in cursor.fetchall():
            ip, proc = row
            if ip not in known_ips:
                known_ips[ip] = []
            known_ips[ip].append(proc)

        return {
            'known_ips': list(known_ips.keys()),
            'ip_process_map': known_ips
        }

    def _calculate_process_baseline(self, cursor) -> Dict:
        """Calculate baseline process behavior"""
        cursor.execute('''
            SELECT process_name, AVG(cpu_percent), AVG(memory_mb)
            FROM process_behavior
            GROUP BY process_name
        ''')

        process_baseline = {}
        for row in cursor.fetchall():
            proc_name, avg_cpu, avg_mem = row
            process_baseline[proc_name] = {
                'avg_cpu': avg_cpu,
                'avg_memory': avg_mem
            }

        return process_baseline

    def detect_anomalies(self, baseline: Dict) -> List[Dict]:
        """Detect anomalies based on baseline"""
        anomalies = []

        # Check login time anomaly
        current_hour = datetime.now().hour
        login_stats = baseline['login_hours']

        if login_stats['mean_hour'] is not None:
            deviation = abs(current_hour - login_stats['mean_hour'])
            if deviation > 2 * login_stats['std_hour']:
                anomalies.append({
                    'type': 'temporal_anomaly',
                    'severity': 'medium',
                    'description': f'Unusual login time: {current_hour}:00',
                    'details': f'Deviation: {deviation:.2f} hours from normal'
                })

        # Check for new network connections
        connections = psutil.net_connections(kind='inet')
        known_ips = set(baseline['network_ips']['known_ips'])

        for conn in connections:
            if conn.raddr and conn.raddr.ip not in known_ips:
                anomalies.append({
                    'type': 'network_anomaly',
                    'severity': 'high',
                    'description': f'New network connection to {conn.raddr.ip}:{conn.raddr.port}',
                    'details': f'Previously unseen IP address'
                })

        return anomalies

    def log_anomaly(self, anomaly: Dict):
        """Log detected anomaly to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO anomalies (timestamp, anomaly_type, severity, description, details)
            VALUES (?, ?, ?, ?, ?)
        ''', (
            datetime.now(),
            anomaly['type'],
            anomaly['severity'],
            anomaly['description'],
            anomaly['details']
        ))

        conn.commit()
        conn.close()

        # Also log to file for immediate visibility
        logger.warning(f"ANOMALY DETECTED: {anomaly['description']} - {anomaly['details']}")

    def run_baseline_collection(self, days: int = 7):
        """Run baseline collection for specified days"""
        logger.info(f"Starting baseline collection for {days} days")
        # In production, this would run continuously
        # For now, we'll simulate with current data collection
        self.collect_login_data()
        self.collect_network_data()
        self.collect_process_data()
        logger.info("Baseline data collection cycle complete")

    def run_monitoring(self):
        """Run active monitoring mode"""
        logger.info("Starting active monitoring mode")

        # Calculate baseline
        baseline = self.calculate_baseline_stats()
        logger.info("Baseline calculated, monitoring for anomalies...")

        # Collect current data
        self.collect_network_data()
        self.collect_process_data()

        # Detect anomalies
        anomalies = self.detect_anomalies(baseline)

        # Log any anomalies found
        for anomaly in anomalies:
            self.log_anomaly(anomaly)

        logger.info(f"Monitoring cycle complete. {len(anomalies)} anomalies detected")

        return anomalies

    def generate_report(self, days: int = 30) -> str:
        """Generate activity report"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        since_date = datetime.now() - timedelta(days=days)

        cursor.execute('''
            SELECT anomaly_type, severity, COUNT(*)
            FROM anomalies
            WHERE timestamp > ?
            GROUP BY anomaly_type, severity
        ''', (since_date,))

        report = f"\n{'='*60}\n"
        report += f"BEHAVIORAL BASELINE MONITOR REPORT\n"
        report += f"Report Period: Last {days} days\n"
        report += f"Generated: {datetime.now()}\n"
        report += f"{'='*60}\n\n"

        report += "ANOMALY SUMMARY:\n"
        report += f"{'-'*60}\n"

        total_anomalies = 0
        for row in cursor.fetchall():
            anom_type, severity, count = row
            report += f"  {anom_type.upper()}: {count} ({severity} severity)\n"
            total_anomalies += count

        report += f"\nTotal Anomalies: {total_anomalies}\n"

        conn.close()
        return report


def main():
    parser = argparse.ArgumentParser(description='Personal Behavioral Baseline Monitor')
    parser.add_argument('--mode', choices=['baseline', 'monitor', 'report'],
                       default='monitor', help='Operation mode')
    parser.add_argument('--baseline-days', type=int, default=7,
                       help='Days to collect baseline data')
    parser.add_argument('--report-days', type=int, default=30,
                       help='Days to include in report')
    parser.add_argument('--db', default='baseline.db',
                       help='Database file path')

    args = parser.parse_args()

    monitor = BaselineMonitor(db_path=args.db)

    if args.mode == 'baseline':
        monitor.run_baseline_collection(days=args.baseline_days)
    elif args.mode == 'monitor':
        monitor.run_monitoring()
    elif args.mode == 'report':
        report = monitor.generate_report(days=args.report_days)
        print(report)


if __name__ == '__main__':
    main()
