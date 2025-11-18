#!/usr/bin/env python3
"""
File Integrity Monitoring with Smart Response
Real-time FIM with automated response playbooks
"""

import argparse
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
import yaml

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False
    print("Warning: watchdog not installed. Install with: pip install watchdog")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('file_monitor.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class FileChangeHandler(FileSystemEventHandler):
    """Handles file system events"""

    def __init__(self, monitor):
        self.monitor = monitor
        super().__init__()

    def on_modified(self, event):
        if not event.is_directory:
            self.monitor.handle_file_change(event.src_path, 'modified')

    def on_created(self, event):
        if not event.is_directory:
            self.monitor.handle_file_change(event.src_path, 'created')

    def on_deleted(self, event):
        if not event.is_directory:
            self.monitor.handle_file_change(event.src_path, 'deleted')


class FileIntegrityMonitor:
    """Main FIM class with smart response capabilities"""

    def __init__(self, config_path: str = "config/monitor_config.yaml",
                 db_path: str = "fim.db"):
        self.config_path = config_path
        self.db_path = db_path
        self.config = {}
        self.whitelist = set()
        self.observers = []
        self.versions_dir = Path(".fim_versions")
        self.versions_dir.mkdir(exist_ok=True)

        self.load_config()
        self.init_database()
        self.load_whitelist()

    def load_config(self):
        """Load monitoring configuration"""
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r') as f:
                    self.config = yaml.safe_load(f) or {}
                logger.info("Configuration loaded successfully")
        except Exception as e:
            logger.error(f"Error loading configuration: {e}")
            self.config = {'monitored_paths': []}

    def init_database(self):
        """Initialize FIM database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Baseline table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS baseline (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT UNIQUE,
                file_hash TEXT,
                file_size INTEGER,
                permissions TEXT,
                last_modified TIMESTAMP,
                baseline_date TIMESTAMP,
                priority TEXT
            )
        ''')

        # Changes table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS changes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                change_date TIMESTAMP,
                file_path TEXT,
                change_type TEXT,
                old_hash TEXT,
                new_hash TEXT,
                process_name TEXT,
                user_name TEXT,
                severity TEXT,
                action_taken TEXT
            )
        ''')

        # Whitelist table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS whitelist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                process_name TEXT UNIQUE,
                added_date TIMESTAMP,
                reason TEXT
            )
        ''')

        # Versions table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT,
                version_number INTEGER,
                version_date TIMESTAMP,
                file_hash TEXT,
                backup_path TEXT,
                change_reason TEXT
            )
        ''')

        conn.commit()
        conn.close()
        logger.info("Database initialized successfully")

    def calculate_file_hash(self, file_path: str) -> Optional[str]:
        """Calculate SHA256 hash of file"""
        try:
            sha256_hash = hashlib.sha256()
            with open(file_path, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except Exception as e:
            logger.debug(f"Error hashing {file_path}: {e}")
            return None

    def create_baseline(self):
        """Create baseline of monitored files"""
        logger.info("Creating file integrity baseline...")
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        total_files = 0
        for path_config in self.config.get('monitored_paths', []):
            path = path_config.get('path')
            recursive = path_config.get('recursive', False)
            priority = path_config.get('priority', 'medium')

            if not os.path.exists(path):
                logger.warning(f"Path does not exist: {path}")
                continue

            if os.path.isfile(path):
                self._baseline_file(cursor, path, priority)
                total_files += 1
            elif os.path.isdir(path):
                if recursive:
                    for root, dirs, files in os.walk(path):
                        for file in files:
                            file_path = os.path.join(root, file)
                            self._baseline_file(cursor, file_path, priority)
                            total_files += 1
                else:
                    for item in os.listdir(path):
                        file_path = os.path.join(path, item)
                        if os.path.isfile(file_path):
                            self._baseline_file(cursor, file_path, priority)
                            total_files += 1

        conn.commit()
        conn.close()
        logger.info(f"Baseline created successfully: {total_files} files")

    def _baseline_file(self, cursor, file_path: str, priority: str):
        """Add single file to baseline"""
        try:
            file_hash = self.calculate_file_hash(file_path)
            if not file_hash:
                return

            stat = os.stat(file_path)
            permissions = oct(stat.st_mode)[-3:]
            last_modified = datetime.fromtimestamp(stat.st_mtime)

            cursor.execute('''
                INSERT OR REPLACE INTO baseline
                (file_path, file_hash, file_size, permissions, last_modified, baseline_date, priority)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                file_path,
                file_hash,
                stat.st_size,
                permissions,
                last_modified,
                datetime.now(),
                priority
            ))

        except Exception as e:
            logger.debug(f"Error baselining {file_path}: {e}")

    def verify_integrity(self) -> List[Dict]:
        """Verify file integrity against baseline"""
        logger.info("Verifying file integrity...")
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('SELECT file_path, file_hash, priority FROM baseline')
        baseline_files = cursor.fetchall()

        changes = []
        for file_path, baseline_hash, priority in baseline_files:
            if not os.path.exists(file_path):
                change = {
                    'file_path': file_path,
                    'change_type': 'deleted',
                    'severity': 'HIGH' if priority == 'critical' else 'MEDIUM',
                    'priority': priority
                }
                changes.append(change)
                self.log_change(change)
                continue

            current_hash = self.calculate_file_hash(file_path)
            if current_hash and current_hash != baseline_hash:
                change = {
                    'file_path': file_path,
                    'change_type': 'modified',
                    'old_hash': baseline_hash,
                    'new_hash': current_hash,
                    'severity': 'CRITICAL' if priority == 'critical' else 'HIGH',
                    'priority': priority
                }
                changes.append(change)
                self.log_change(change)

        conn.close()
        logger.info(f"Integrity verification complete: {len(changes)} changes detected")
        return changes

    def handle_file_change(self, file_path: str, change_type: str):
        """Handle detected file change with smart response"""
        logger.info(f"File change detected: {file_path} ({change_type})")

        # Get process that modified the file (simplified)
        process_name = self.get_modifying_process(file_path)

        # Check if process is whitelisted
        if process_name in self.whitelist:
            logger.info(f"Change by whitelisted process: {process_name}")
            severity = "LOW"
        else:
            severity = "HIGH"
            logger.warning(f"Change by unknown process: {process_name}")

        # Get baseline info
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT file_hash, priority FROM baseline WHERE file_path = ?', (file_path,))
        baseline = cursor.fetchone()

        if baseline:
            old_hash, priority = baseline
            new_hash = self.calculate_file_hash(file_path) if os.path.exists(file_path) else None

            # Create version backup
            if change_type == 'modified' and os.path.exists(file_path):
                self.create_version_backup(file_path, old_hash, new_hash)

            # Execute response playbook
            response_action = self.execute_response_playbook(
                file_path, change_type, severity, priority, process_name
            )

            # Log the change
            change = {
                'file_path': file_path,
                'change_type': change_type,
                'old_hash': old_hash,
                'new_hash': new_hash,
                'process_name': process_name,
                'severity': severity,
                'action_taken': response_action
            }
            self.log_change(change)

        conn.close()

    def get_modifying_process(self, file_path: str) -> str:
        """Get process that modified the file (simplified)"""
        # In production, use lsof on Linux or handle APIs on Windows
        # For now, return placeholder
        return "unknown"

    def execute_response_playbook(self, file_path: str, change_type: str,
                                   severity: str, priority: str, process_name: str) -> str:
        """Execute automated response based on severity and configuration"""
        actions = []

        # Critical files get immediate response
        if priority == 'critical' and severity in ['HIGH', 'CRITICAL']:
            # Create forensic copy
            if os.path.exists(file_path):
                forensic_path = self.create_forensic_copy(file_path)
                actions.append(f"forensic_copy:{forensic_path}")

            # Alert
            self.send_alert(f"CRITICAL: {file_path} modified by {process_name}")
            actions.append("alert_sent")

            # Auto-rollback if configured
            if self.config.get('response', {}).get('auto_rollback', False):
                if self.rollback_file(file_path):
                    actions.append("auto_rollback")

        return ",".join(actions) if actions else "logged"

    def create_version_backup(self, file_path: str, old_hash: str, new_hash: str):
        """Create versioned backup of file"""
        try:
            # Create directory structure
            rel_path = os.path.relpath(file_path, '/')
            version_dir = self.versions_dir / rel_path
            version_dir.mkdir(parents=True, exist_ok=True)

            # Get next version number
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute(
                'SELECT MAX(version_number) FROM versions WHERE file_path = ?',
                (file_path,)
            )
            max_version = cursor.fetchone()[0] or 0
            next_version = max_version + 1

            # Create backup
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            backup_filename = f"v{next_version}_{timestamp}.bak"
            backup_path = version_dir / backup_filename

            shutil.copy2(file_path, backup_path)

            # Record version
            cursor.execute('''
                INSERT INTO versions
                (file_path, version_number, version_date, file_hash, backup_path, change_reason)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                file_path,
                next_version,
                datetime.now(),
                new_hash,
                str(backup_path),
                'automated_backup'
            ))

            conn.commit()
            conn.close()

            logger.info(f"Version backup created: {backup_path}")

        except Exception as e:
            logger.error(f"Error creating version backup: {e}")

    def create_forensic_copy(self, file_path: str) -> str:
        """Create forensic copy for analysis"""
        try:
            forensic_dir = Path("forensic_copies")
            forensic_dir.mkdir(exist_ok=True)

            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = os.path.basename(file_path)
            forensic_path = forensic_dir / f"{timestamp}_{filename}"

            shutil.copy2(file_path, forensic_path)
            logger.info(f"Forensic copy created: {forensic_path}")
            return str(forensic_path)

        except Exception as e:
            logger.error(f"Error creating forensic copy: {e}")
            return ""

    def rollback_file(self, file_path: str, version: Optional[int] = None) -> bool:
        """Rollback file to previous version"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            if version:
                cursor.execute(
                    'SELECT backup_path FROM versions WHERE file_path = ? AND version_number = ?',
                    (file_path, version)
                )
            else:
                # Get latest version
                cursor.execute(
                    'SELECT backup_path FROM versions WHERE file_path = ? ORDER BY version_number DESC LIMIT 1',
                    (file_path,)
                )

            result = cursor.fetchone()
            conn.close()

            if result:
                backup_path = result[0]
                if os.path.exists(backup_path):
                    shutil.copy2(backup_path, file_path)
                    logger.info(f"File rolled back: {file_path}")
                    return True

            logger.warning(f"No backup found for rollback: {file_path}")
            return False

        except Exception as e:
            logger.error(f"Error rolling back file: {e}")
            return False

    def log_change(self, change: Dict):
        """Log file change to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO changes
            (change_date, file_path, change_type, old_hash, new_hash, process_name, severity, action_taken)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            datetime.now(),
            change['file_path'],
            change['change_type'],
            change.get('old_hash', ''),
            change.get('new_hash', ''),
            change.get('process_name', ''),
            change['severity'],
            change.get('action_taken', 'logged')
        ))

        conn.commit()
        conn.close()

    def send_alert(self, message: str):
        """Send alert notification"""
        logger.warning(f"ALERT: {message}")
        # In production, integrate with email/Slack/etc

    def load_whitelist(self):
        """Load process whitelist from database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT process_name FROM whitelist')
        self.whitelist = {row[0] for row in cursor.fetchall()}
        conn.close()

    def start_monitoring(self):
        """Start real-time file monitoring"""
        if not WATCHDOG_AVAILABLE:
            logger.error("Watchdog library not available. Cannot start real-time monitoring.")
            return

        logger.info("Starting real-time file monitoring...")

        event_handler = FileChangeHandler(self)

        for path_config in self.config.get('monitored_paths', []):
            path = path_config.get('path')
            recursive = path_config.get('recursive', False)

            if os.path.exists(path):
                observer = Observer()
                observer.schedule(event_handler, path, recursive=recursive)
                observer.start()
                self.observers.append(observer)
                logger.info(f"Monitoring: {path} (recursive: {recursive})")

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            for observer in self.observers:
                observer.stop()

        for observer in self.observers:
            observer.join()


def main():
    parser = argparse.ArgumentParser(description='File Integrity Monitor with Smart Response')
    parser.add_argument('--baseline', action='store_true', help='Create baseline')
    parser.add_argument('--verify', action='store_true', help='Verify integrity')
    parser.add_argument('--monitor', action='store_true', help='Start real-time monitoring')
    parser.add_argument('--rollback', type=str, help='File path to rollback')
    parser.add_argument('--version', type=int, help='Version number for rollback')

    args = parser.parse_args()

    monitor = FileIntegrityMonitor()

    if args.baseline:
        monitor.create_baseline()

    if args.verify:
        changes = monitor.verify_integrity()
        if changes:
            print(f"\n{len(changes)} changes detected:")
            for change in changes:
                print(f"  [{change['severity']}] {change['file_path']}: {change['change_type']}")

    if args.monitor:
        monitor.start_monitoring()

    if args.rollback:
        monitor.rollback_file(args.rollback, args.version)

    if not any([args.baseline, args.verify, args.monitor, args.rollback]):
        parser.print_help()


if __name__ == '__main__':
    main()
