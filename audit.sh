#!/bin/bash

# Linux Security Auditor
# Author: Jackson Gabriel
# Purpose: Identify potential Linux security risks
# Create security report
umask 077
mkdir -p reports

REPORT="reports/audit_report_$(date +%Y%m%d_%H%M%S).csv"

echo "Timestamp,Security Check,Status,Severity,Recommendation" > "$REPORT"

# Function to record security findings
log_result() {
    echo "$(date '+%Y-%m-%d %H:%M:%S'),$1,$2,$3,$4" >> "$REPORT"
}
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
echo ""
echo "[2] Checking Privileged Accounts"

if privileged_accounts=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd); then
    if [ -z "$privileged_accounts" ]; then
        echo "[PASS] No unexpected UID-0 accounts found."
        log_result "Privileged Accounts" "PASS" "NONE" "No action required"
    else
        echo "[FAIL] Unexpected UID-0 accounts detected."
        echo "$privileged_accounts"
        log_result "Privileged Accounts" "FAIL" "HIGH" "Investigate unexpected root privileges"
    fi
else
    echo "[WARN] Unable to inspect accounts."
    log_result "Privileged Accounts" "WARN" "UNKNOWN" "Review account access"
fi

echo ""
echo ""
echo "[3] Checking Accounts with Empty Password Fields"

if [ -r /etc/shadow ] && empty_passwords=$(awk -F: '$2 == "" {print $1}' /etc/shadow); then
    if [ -z "$empty_passwords" ]; then
        echo "[PASS] No empty password fields detected."
        log_result "Password Security" "PASS" "NONE" "No action required"
    else
        echo "[FAIL] Empty password fields detected."
        echo "$empty_passwords"
        log_result "Password Security" "FAIL" "HIGH" "Secure affected accounts"
    fi
else
    echo "[WARN] Unable to inspect password records."
    log_result "Password Security" "WARN" "UNKNOWN" "Review audit permissions"
fi

echo ""
echo ""
echo "[4] Checking Critical File Permissions"

for file in /etc/passwd /etc/shadow /etc/group; do

    if ! permissions=$(stat -c "%a" "$file"); then
        echo "[WARN] Unable to inspect $file"
        log_result "$file Permissions" "WARN" "UNKNOWN" "Inspect file manually"
        continue
    fi

    if [ "$file" = "/etc/shadow" ]; then
        expected="640"
    else
        expected="644"
    fi

    if [ "$permissions" = "$expected" ]; then
        echo "[PASS] $file permissions: $permissions"
        log_result "$file Permissions" "PASS" "NONE" "No action required"
    else
        echo "[WARN] $file permissions: $permissions"
        log_result "$file Permissions" "WARN" "MEDIUM" "Review baseline permissions"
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
echo ""
echo "Security report saved to: $REPORT"