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

privileged_accounts=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)

if [ -z "$privileged_accounts" ]; then
    echo "[PASS] No unexpected UID-0 accounts found."
else
    echo "[FAIL] Unexpected UID-0 accounts detected."
    echo "$privileged_accounts"
    echo "Severity: HIGH"
    echo "Recommendation: Investigate unauthorized root privileges."
fi

echo ""
echo ""
echo "[3] Checking Accounts with Empty Password Fields"

if [ -r /etc/shadow ]; then
    if empty_passwords=$(awk -F: '$2 == "" {print $1}' /etc/shadow); then
        if [ -z "$empty_passwords" ]; then
            echo "[PASS] No empty password fields detected."
        else
            echo "[FAIL] Accounts with empty password fields detected."
            echo "$empty_passwords"
            echo "Severity: HIGH"
            echo "Recommendation: Secure affected accounts."
        fi
    else
        echo "[WARN] Unable to read password records."
    fi
else
    echo "[WARN] Insufficient permissions to check passwords."
fi

if [ -r /etc/shadow ]; then
    awk -F: '$2 == "" {print $1}' /etc/shadow
else
    echo "Insufficient permissions to perform check."
fi

echo ""
echo ""
echo "[4] Checking Critical File Permissions"

for file in /etc/passwd /etc/shadow /etc/group; do

    if ! permissions=$(stat -c "%a" "$file"); then
        echo "[WARN] Unable to inspect $file"
        continue
    fi

    if [ "$file" = "/etc/shadow" ]; then
        expected="640"
    else
        expected="644"
    fi

    if [ "$permissions" = "$expected" ]; then
        echo "[PASS] $file permissions: $permissions"
    else
        echo "[WARN] $file permissions: $permissions"
        echo "Expected baseline: $expected"
        echo "Recommendation: Review file permissions."
    fi

done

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