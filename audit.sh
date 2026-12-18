#!/bin/bash

# Linux Security Auditor
# Author: Jackson Gabriel
# Purpose: Identify potential Linux security risks

echo "======================================"
echo "       LINUX SECURITY AUDITOR"
echo "======================================"

echo "Audit Date: $(date)"
echo "Hostname: $(hostname)"
echo "Current User: $(whoami)"

echo ""
echo "[1] Operating System Information"
cat /etc/os-release

echo ""
echo "[2] Checking Privileged Accounts"

awk -F: '$3 == 0 {print $1}' /etc/passwd

echo ""
echo "[3] Checking Accounts with Empty Password Fields"

if [ -r /etc/shadow ]; then
    awk -F: '$2 == "" {print $1}' /etc/shadow
else
    echo "Insufficient permissions to perform check."
fi

echo ""
echo "[4] Checking Critical File Permissions"

ls -l /etc/passwd /etc/shadow /etc/group

echo ""
echo "[5] Checking Listening Network Ports"

ss -tuln

echo ""
echo "[6] Checking Failed Login Attempts"

if command -v lastb >/dev/null 2>&1; then
    lastb -n 10
else
    echo "Failed login history unavailable."
fi

echo ""
echo "======================================"
echo "       SECURITY AUDIT COMPLETE"
echo "======================================"