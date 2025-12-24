#!/usr/bin/env python3
"""
Network Automation and Compliance Auditing Platform
Main script for auditing network devices
"""

import argparse
import json
import logging
import os
import sys
import getpass
import difflib
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

import yaml
from netmiko import ConnectHandler
from netmiko.exceptions import NetMikoTimeoutException, NetMikoAuthenticationException

from compliance_rules import ComplianceChecker


# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('audit.log')
    ]
)
logger = logging.getLogger(__name__)


class NetworkAuditor:
    """Main class for network device auditing"""
    
    def __init__(self, inventory_path: str, baseline_dir: str, output_dir: str):
        """
        Initialize the Network Auditor
        
        Args:
            inventory_path: Path to devices inventory YAML file
            baseline_dir: Directory containing baseline configurations
            output_dir: Directory for audit outputs
        """
        self.inventory_path = inventory_path
        self.baseline_dir = Path(baseline_dir)
        self.output_dir = Path(output_dir)
        self.compliance_checker = ComplianceChecker()
        
        # Create directories if they don't exist
        self.baseline_dir.mkdir(parents=True, exist_ok=True)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Load inventory
        self.devices = self._load_inventory()
    
    def _load_inventory(self) -> List[Dict]:
        """Load device inventory from YAML file"""
        try:
            with open(self.inventory_path, 'r') as f:
                inventory = yaml.safe_load(f)
                devices = inventory.get('devices', [])
                logger.info(f"Loaded {len(devices)} devices from inventory")
                return devices
        except FileNotFoundError:
            logger.error(f"Inventory file not found: {self.inventory_path}")
            sys.exit(1)
        except yaml.YAMLError as e:
            logger.error(f"Error parsing inventory YAML: {e}")
            sys.exit(1)
    
    def _get_credentials(self) -> tuple:
        """Get credentials from environment variables or prompt"""
        username = os.environ.get('NET_USER')
        password = os.environ.get('NET_PASS')
        
        if not username:
            username = input("Enter network device username: ")
        
        if not password:
            password = getpass.getpass("Enter network device password: ")
        
        return username, password
    
    def _connect_to_device(self, device: Dict, username: str, password: str) -> Optional[ConnectHandler]:
        """
        Establish SSH connection to network device
        
        Args:
            device: Device dictionary with connection parameters
            username: SSH username
            password: SSH password
            
        Returns:
            ConnectHandler instance or None if connection failed
        """
        device_params = {
            'device_type': device.get('device_type', 'cisco_ios'),
            'host': device['host'],
            'username': username,
            'password': password,
            'port': device.get('port', 22),
            'timeout': device.get('timeout', 30),
            'session_log': f"{self.output_dir}/{device['name']}_session.log"
        }
        
        # Add optional parameters
        if 'secret' in device or os.environ.get('NET_SECRET'):
            device_params['secret'] = device.get('secret', os.environ.get('NET_SECRET'))
        
        try:
            logger.info(f"Connecting to {device['name']} ({device['host']})...")
            connection = ConnectHandler(**device_params)
            logger.info(f"Successfully connected to {device['name']}")
            return connection
        except NetMikoTimeoutException:
            logger.error(f"Timeout connecting to {device['name']} ({device['host']})")
            return None
        except NetMikoAuthenticationException:
            logger.error(f"Authentication failed for {device['name']} ({device['host']})")
            return None
        except Exception as e:
            logger.error(f"Error connecting to {device['name']}: {str(e)}")
            return None
    
    def _get_running_config(self, connection: ConnectHandler) -> str:
        """Get running configuration from device"""
        try:
            config = connection.send_command('show running-config', read_timeout=60)
            return config
        except Exception as e:
            logger.error(f"Error retrieving running config: {str(e)}")
            return ""
    
    def _save_running_config(self, device_name: str, config: str):
        """Save running configuration to file"""
        device_dir = self.output_dir / device_name
        device_dir.mkdir(parents=True, exist_ok=True)
        
        config_file = device_dir / "running_config.txt"
        with open(config_file, 'w') as f:
            f.write(config)
        
        logger.info(f"Saved running config to {config_file}")
    
    def _run_compliance_checks(self, device_name: str, config: str) -> Dict:
        """Run compliance checks and save results"""
        logger.info(f"Running compliance checks for {device_name}...")
        
        results = self.compliance_checker.run_all_checks(config)
        summary = self.compliance_checker.get_summary(results)
        
        # Add metadata
        output = {
            'device': device_name,
            'timestamp': datetime.now().isoformat(),
            'summary': summary,
            'checks': results
        }
        
        # Save to JSON
        device_dir = self.output_dir / device_name
        facts_file = device_dir / "facts.json"
        with open(facts_file, 'w') as f:
            json.dump(output, f, indent=2)
        
        logger.info(f"Saved compliance facts to {facts_file}")
        logger.info(f"Compliance Summary: {summary['passed']}/{summary['total']} checks passed")
        
        return output
    
    def _generate_audit_report(self, device_name: str, compliance_data: Dict, has_drift: bool):
        """Generate human-readable audit report in Markdown"""
        device_dir = self.output_dir / device_name
        report_file = device_dir / "audit_report.md"
        
        summary = compliance_data['summary']
        checks = compliance_data['checks']
        
        # Generate report
        report = f"""# Audit Report: {device_name}

**Generated:** {compliance_data['timestamp']}

## Summary

- **Total Checks:** {summary['total']}
- **Passed:** {summary['passed']} ✓
- **Failed:** {summary['failed']} ✗
- **Configuration Drift:** {'YES ⚠️' if has_drift else 'NO ✓'}

### Failed Checks by Severity
- **Critical:** {summary['critical_failed']}
- **High:** {summary['high_failed']}
- **Medium:** {summary['medium_failed']}

## Compliance Check Details

"""
        
        # Group checks by status
        passed_checks = []
        failed_checks = []
        
        for check_name, result in checks.items():
            if result['passed']:
                passed_checks.append((check_name, result))
            else:
                failed_checks.append((check_name, result))
        
        # Failed checks first
        if failed_checks:
            report += "### ❌ Failed Checks\n\n"
            for check_name, result in failed_checks:
                severity = result['severity']
                emoji = "🔴" if severity == "CRITICAL" else "🟠" if severity == "HIGH" else "🟡"
                report += f"#### {emoji} {check_name.replace('_', ' ').title()}\n"
                report += f"- **Severity:** {severity}\n"
                report += f"- **Details:** {result['details']}\n\n"
        
        # Passed checks
        if passed_checks:
            report += "### ✅ Passed Checks\n\n"
            for check_name, result in passed_checks:
                report += f"- **{check_name.replace('_', ' ').title()}:** {result['details']}\n"
        
        # Drift section
        report += "\n## Configuration Drift\n\n"
        if has_drift:
            report += "⚠️ **Configuration drift detected!** See `drift.diff` for details.\n"
        else:
            report += "✓ No configuration drift detected.\n"
        
        # Recommendations
        if failed_checks:
            report += "\n## Recommendations\n\n"
            for check_name, result in failed_checks:
                if result['severity'] == 'CRITICAL':
                    report += f"- **URGENT:** Address {check_name.replace('_', ' ')}\n"
        
        # Save report
        with open(report_file, 'w') as f:
            f.write(report)
        
        logger.info(f"Generated audit report: {report_file}")
    
    def _check_drift(self, device_name: str, current_config: str) -> bool:
        """
        Check for configuration drift against baseline
        
        Returns:
            True if drift detected, False otherwise
        """
        baseline_file = self.baseline_dir / f"{device_name}.txt"
        device_dir = self.output_dir / device_name
        drift_file = device_dir / "drift.diff"
        
        if not baseline_file.exists():
            logger.warning(f"No baseline found for {device_name}")
            with open(drift_file, 'w') as f:
                f.write("No baseline configuration available for comparison.\n")
            return False
        
        # Load baseline
        with open(baseline_file, 'r') as f:
            baseline_config = f.read()
        
        # Generate diff
        baseline_lines = baseline_config.splitlines(keepends=True)
        current_lines = current_config.splitlines(keepends=True)
        
        diff = list(difflib.unified_diff(
            baseline_lines,
            current_lines,
            fromfile=f'baseline/{device_name}.txt',
            tofile=f'current/{device_name}.txt',
            lineterm=''
        ))
        
        has_drift = len(diff) > 0
        
        # Save diff
        with open(drift_file, 'w') as f:
            if diff:
                f.write(''.join(diff))
                logger.warning(f"Configuration drift detected for {device_name}")
            else:
                f.write("No configuration drift detected.\n")
                logger.info(f"No drift detected for {device_name}")
        
        return has_drift
    
    def _save_baseline(self, device_name: str, config: str):
        """Save configuration as baseline"""
        baseline_file = self.baseline_dir / f"{device_name}.txt"
        with open(baseline_file, 'w') as f:
            f.write(config)
        logger.info(f"Saved baseline configuration: {baseline_file}")
    
    def audit_device(self, device: Dict, username: str, password: str, 
                    baseline_init: bool = False, check_only: bool = False) -> bool:
        """
        Audit a single network device
        
        Args:
            device: Device dictionary
            username: SSH username
            password: SSH password
            baseline_init: If True, save config as baseline
            check_only: If True, only run checks without connecting
            
        Returns:
            True if audit successful, False otherwise
        """
        device_name = device['name']
        logger.info(f"\n{'='*60}")
        logger.info(f"Auditing device: {device_name}")
        logger.info(f"{'='*60}")
        
        try:
            # Connect to device
            connection = self._connect_to_device(device, username, password)
            if not connection:
                return False
            
            # Get running config
            running_config = self._get_running_config(connection)
            if not running_config:
                logger.error(f"Failed to retrieve running config from {device_name}")
                connection.disconnect()
                return False
            
            # Save running config
            self._save_running_config(device_name, running_config)
            
            # Baseline initialization mode
            if baseline_init:
                self._save_baseline(device_name, running_config)
            
            # Run compliance checks
            compliance_data = self._run_compliance_checks(device_name, running_config)
            
            # Check for drift
            has_drift = self._check_drift(device_name, running_config)
            
            # Generate audit report
            self._generate_audit_report(device_name, compliance_data, has_drift)
            
            # Disconnect
            connection.disconnect()
            logger.info(f"✓ Audit completed successfully for {device_name}")
            
            return True
            
        except Exception as e:
            logger.error(f"Error auditing {device_name}: {str(e)}")
            return False
    
    def run_audit(self, device_filter: Optional[str] = None, 
                  baseline_init: bool = False, 
                  check_only: bool = False):
        """
        Run audit on all devices or filtered device
        
        Args:
            device_filter: If specified, only audit device with this name
            baseline_init: If True, save configs as baselines
            check_only: If True, only run checks without connecting
        """
        # Get credentials once
        username, password = self._get_credentials()
        
        # Filter devices if specified
        devices_to_audit = self.devices
        if device_filter:
            devices_to_audit = [d for d in self.devices if d['name'] == device_filter]
            if not devices_to_audit:
                logger.error(f"Device '{device_filter}' not found in inventory")
                return
        
        # Audit each device
        results = {
            'successful': [],
            'failed': []
        }
        
        for device in devices_to_audit:
            success = self.audit_device(device, username, password, baseline_init, check_only)
            if success:
                results['successful'].append(device['name'])
            else:
                results['failed'].append(device['name'])
        
        # Print summary
        logger.info(f"\n{'='*60}")
        logger.info("AUDIT SUMMARY")
        logger.info(f"{'='*60}")
        logger.info(f"Total devices: {len(devices_to_audit)}")
        logger.info(f"Successful: {len(results['successful'])}")
        logger.info(f"Failed: {len(results['failed'])}")
        
        if results['failed']:
            logger.warning(f"Failed devices: {', '.join(results['failed'])}")


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Network Automation and Compliance Auditing Platform',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run full audit on all devices
  python audit.py --inventory inventory/devices.yaml

  # Initialize baselines for all devices
  python audit.py --inventory inventory/devices.yaml --baseline-init

  # Audit specific device
  python audit.py --inventory inventory/devices.yaml --device router01

  # Use custom paths
  python audit.py --inventory inventory/devices.yaml --baseline baseline/ --out artifacts/
        """
    )
    
    parser.add_argument(
        '--inventory',
        required=True,
        help='Path to device inventory YAML file'
    )
    
    parser.add_argument(
        '--baseline',
        default='baseline/',
        help='Directory for baseline configurations (default: baseline/)'
    )
    
    parser.add_argument(
        '--out',
        default='artifacts/',
        help='Output directory for audit artifacts (default: artifacts/)'
    )
    
    parser.add_argument(
        '--baseline-init',
        action='store_true',
        help='Initialize baselines by saving current configs'
    )
    
    parser.add_argument(
        '--check-only',
        action='store_true',
        help='Run compliance checks only (no device connection)'
    )
    
    parser.add_argument(
        '--device',
        help='Audit specific device by name'
    )
    
    args = parser.parse_args()
    
    # Create auditor instance
    auditor = NetworkAuditor(
        inventory_path=args.inventory,
        baseline_dir=args.baseline,
        output_dir=args.out
    )
    
    # Run audit
    try:
        auditor.run_audit(
            device_filter=args.device,
            baseline_init=args.baseline_init,
            check_only=args.check_only
        )
    except KeyboardInterrupt:
        logger.info("\nAudit interrupted by user")
        sys.exit(1)


if __name__ == '__main__':
    main()

