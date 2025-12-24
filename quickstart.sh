#!/bin/bash
# Quick Setup Script

set -e

echo "Setting up Network Automation Platform..."

# Create virtual environment
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo "✓ Virtual environment created"
fi

# Activate and install dependencies
source venv/bin/activate
pip install --upgrade pip -q
pip install -r requirements.txt -q
echo "✓ Python dependencies installed"

# Install Ansible collections
ansible-galaxy collection install cisco.ios --force -q
ansible-galaxy collection install ansible.netcommon --force -q
echo "✓ Ansible collections installed"

# Create directories
mkdir -p baseline artifacts backups
echo "✓ Directories created"

echo ""
echo "Setup complete! Next steps:"
echo "  1. Configure devices in inventory/devices.yaml"
echo "  2. Set credentials: export NET_USER=admin NET_PASS=password"
echo "  3. Run: python audit.py --inventory inventory/devices.yaml --baseline-init"
