"""
Compliance Rules for Network Device Auditing
Defines checks for common security and configuration best practices
"""

import re
from typing import Dict, List, Tuple


class ComplianceChecker:
    """Checks running configuration against compliance rules"""
    
    def __init__(self):
        self.rules = [
            self.check_ssh_enabled,
            self.check_telnet_disabled,
            self.check_password_encryption,
            self.check_ntp_configured,
            self.check_logging_buffered,
            self.check_snmp_community_secure,
            self.check_aaa_new_model,
            self.check_banner_configured,
        ]
    
    def run_all_checks(self, config: str) -> Dict[str, dict]:
        """
        Run all compliance checks on the configuration
        
        Args:
            config: Device running configuration as string
            
        Returns:
            Dictionary of check results with pass/fail status and details
        """
        results = {}
        
        for rule_func in self.rules:
            rule_name = rule_func.__name__.replace('check_', '')
            passed, details = rule_func(config)
            results[rule_name] = {
                'passed': passed,
                'details': details,
                'severity': self._get_severity(rule_name)
            }
        
        return results
    
    @staticmethod
    def _get_severity(rule_name: str) -> str:
        """Assign severity level to each rule"""
        critical_rules = ['telnet_disabled', 'ssh_enabled', 'password_encryption']
        high_rules = ['snmp_community_secure', 'aaa_new_model']
        
        if rule_name in critical_rules:
            return 'CRITICAL'
        elif rule_name in high_rules:
            return 'HIGH'
        else:
            return 'MEDIUM'
    
    @staticmethod
    def check_ssh_enabled(config: str) -> Tuple[bool, str]:
        """Check if SSH is enabled"""
        # Look for SSH configuration
        ssh_patterns = [
            r'ip ssh version',
            r'crypto key generate rsa',
            r'transport input.*ssh'
        ]
        
        for pattern in ssh_patterns:
            if re.search(pattern, config, re.IGNORECASE):
                return True, "SSH is configured"
        
        return False, "SSH is not configured - SECURITY RISK"
    
    @staticmethod
    def check_telnet_disabled(config: str) -> Tuple[bool, str]:
        """Check if telnet is disabled on VTY lines"""
        # Look for telnet in transport input
        if re.search(r'transport input.*telnet', config, re.IGNORECASE):
            return False, "Telnet is enabled - SECURITY RISK"
        
        # Check if transport input is set to ssh only
        if re.search(r'transport input ssh', config, re.IGNORECASE):
            return True, "Telnet is disabled, SSH only"
        
        # If no explicit transport input, it might default to all
        return True, "No explicit telnet configuration found"
    
    @staticmethod
    def check_password_encryption(config: str) -> Tuple[bool, str]:
        """Check if password encryption is enabled"""
        if re.search(r'service password-encryption', config, re.IGNORECASE):
            return True, "Password encryption is enabled"
        
        return False, "Password encryption is not enabled - passwords stored in clear text"
    
    @staticmethod
    def check_ntp_configured(config: str) -> Tuple[bool, str]:
        """Check if NTP is configured"""
        ntp_match = re.findall(r'ntp server\s+(\S+)', config, re.IGNORECASE)
        
        if ntp_match:
            servers = ', '.join(ntp_match)
            return True, f"NTP is configured with servers: {servers}"
        
        return False, "NTP is not configured - time sync may be unreliable"
    
    @staticmethod
    def check_logging_buffered(config: str) -> Tuple[bool, str]:
        """Check if logging buffered is configured"""
        if re.search(r'logging buffered', config, re.IGNORECASE):
            return True, "Logging buffered is configured"
        
        return False, "Logging buffered is not configured - logs may be lost"
    
    @staticmethod
    def check_snmp_community_secure(config: str) -> Tuple[bool, str]:
        """Check if SNMP community strings are not using default values"""
        insecure_communities = ['public', 'private']
        
        for community in insecure_communities:
            pattern = rf'snmp-server community\s+{community}'
            if re.search(pattern, config, re.IGNORECASE):
                return False, f"Insecure SNMP community '{community}' detected - SECURITY RISK"
        
        # Check if SNMP is configured at all
        if re.search(r'snmp-server community', config, re.IGNORECASE):
            return True, "SNMP configured without default community strings"
        
        return True, "No SNMP configuration found (secure by default)"
    
    @staticmethod
    def check_aaa_new_model(config: str) -> Tuple[bool, str]:
        """Check if AAA new-model is enabled"""
        if re.search(r'aaa new-model', config, re.IGNORECASE):
            return True, "AAA new-model is enabled"
        
        return False, "AAA new-model is not enabled - consider enabling for better access control"
    
    @staticmethod
    def check_banner_configured(config: str) -> Tuple[bool, str]:
        """Check if login banner is configured"""
        if re.search(r'banner (login|motd)', config, re.IGNORECASE):
            return True, "Login banner is configured"
        
        return False, "Login banner is not configured - recommended for legal notices"
    
    def get_summary(self, results: Dict[str, dict]) -> Dict[str, int]:
        """
        Generate summary statistics from check results
        
        Args:
            results: Dictionary of check results
            
        Returns:
            Summary with counts of passed/failed checks by severity
        """
        summary = {
            'total': len(results),
            'passed': sum(1 for r in results.values() if r['passed']),
            'failed': sum(1 for r in results.values() if not r['passed']),
            'critical_failed': 0,
            'high_failed': 0,
            'medium_failed': 0
        }
        
        for result in results.values():
            if not result['passed']:
                severity = result['severity']
                if severity == 'CRITICAL':
                    summary['critical_failed'] += 1
                elif severity == 'HIGH':
                    summary['high_failed'] += 1
                else:
                    summary['medium_failed'] += 1
        
        return summary

