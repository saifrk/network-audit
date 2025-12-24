#!/usr/bin/env python3
"""
Test script for compliance rules
"""

from compliance_rules import ComplianceChecker


def test_sample_config():
    """Test compliance checker with sample configuration"""
    
    sample_config = """
version 15.2
service timestamps debug datetime msec
service timestamps log datetime msec
service password-encryption
hostname ROUTER01
aaa new-model
aaa authentication login default local
username admin privilege 15 secret 5 $1$xyz$abc123
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.0
ip ssh version 2
ntp server 10.0.0.1
ntp server 10.0.0.2
logging buffered 51200 warnings
snmp-server community mycommunity RO
banner login ^C
Authorized Access Only
^C
line vty 0 4
 transport input ssh
end
"""
    
    print("Testing Compliance Rules")
    print("=" * 60)
    
    checker = ComplianceChecker()
    results = checker.run_all_checks(sample_config)
    
    for rule_name, result in results.items():
        status = "✓ PASS" if result['passed'] else "✗ FAIL"
        severity = result['severity']
        print(f"{status} [{severity:8}] {rule_name.replace('_', ' ').title()}")
        print(f"   {result['details']}")
    
    summary = checker.get_summary(results)
    
    print("\n" + "=" * 60)
    print(f"Total: {summary['total']} | Passed: {summary['passed']} | Failed: {summary['failed']}")
    compliance_pct = (summary['passed'] / summary['total']) * 100
    print(f"Compliance Score: {compliance_pct:.1f}%")


if __name__ == '__main__':
    test_sample_config()
