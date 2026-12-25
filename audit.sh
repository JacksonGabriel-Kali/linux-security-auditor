#!/bin/bash

# Linux Security Auditor
# Author: Jackson Gabriel
# Purpose: Identify potential Linux security risks
# Create security report
# Configurable account files for safe testing
PASSWD_FILE="${AUDIT_PASSWD_FILE:-/etc/passwd}"
SHADOW_FILE="${AUDIT_SHADOW_FILE:-/etc/shadow}"

umask 077
mkdir -p reports

REPORT="reports/audit_report_$(date +%Y%m%d_%H%M%S).csv"

echo "Timestamp,Security Check,Status,Severity,Recommendation,NIST Control" > "$REPORT"

# Initialize audit counters
PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0
INFO_COUNT=0
SKIP_COUNT=0

HIGH_COUNT=0
MEDIUM_COUNT=0
LOW_COUNT=0
# Map security checks to NIST SP 800-53 Rev. 5
get_nist_control() {

    case "$1" in

        "Privileged Accounts")
            echo "AC-2; AC-6"
            ;;

        "Password Security")
            echo "IA-5"
            ;;

        "/etc/passwd Permissions")
            echo "AC-3; CM-6"
            ;;

        "/etc/shadow Permissions")
            echo "AC-3; IA-5"
            ;;

        "/etc/group Permissions")
            echo "AC-3; CM-6"
            ;;

        "Network Exposure")
            echo "CM-7"
            ;;

        "Failed Login History")
            echo "AU-6"
            ;;

        "SSH Root Login")
            echo "AC-6; AC-17"
            ;;

        "SSH Password Authentication")
            echo "IA-5; AC-17"
            ;;

        "SSH Empty Passwords")
            echo "IA-5"
            ;;

        "SSH Configuration"|"SSH Server")
            echo "CM-6; CM-7"
            ;;

        *)
            echo "UNMAPPED"
            ;;

    esac
}

# Record and count security findings
log_result() {

    local nist_control
    nist_control=$(get_nist_control "$1")

    echo "$(date '+%Y-%m-%d %H:%M:%S'),$1,$2,$3,$4,$nist_control" >> "$REPORT"

    # Count audit results
    case "$2" in
        PASS) ((PASS_COUNT+=1)) ;;
        FAIL) ((FAIL_COUNT+=1)) ;;
        WARN) ((WARN_COUNT+=1)) ;;
        INFO) ((INFO_COUNT+=1)) ;;
        SKIP) ((SKIP_COUNT+=1)) ;;
    esac

    # Count severity levels
    case "$3" in
        HIGH) ((HIGH_COUNT+=1)) ;;
        MEDIUM) ((MEDIUM_COUNT+=1)) ;;
        LOW) ((LOW_COUNT+=1)) ;;
    esac

    return 0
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

if privileged_accounts=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' "$PASSWD_FILE"); then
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
if [ -r "$SHADOW_FILE" ] && empty_passwords=$(awk -F: '$2 == "" {print $1}' "$SHADOW_FILE"); then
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

if network_output=$(ss -tulnH); then
    echo "$network_output"

    port_count=$(printf '%s\n' "$network_output" | awk 'NF {n++} END {print n+0}')

    echo "[INFO] $port_count listening sockets detected."

    log_result "Network Exposure" "INFO" "NONE" "Review listening services"
else
    echo "[WARN] Unable to inspect network ports."

    log_result "Network Exposure" "WARN" "UNKNOWN" "Inspect network services manually"
fi

echo ""
echo "[6] Checking Failed Login Attempts"

if command -v lastb >/dev/null 2>&1 &&
   login_history=$(lastb -n 10 2>/dev/null); then

    echo "$login_history"
    log_result "Failed Login History" "INFO" "NONE" "Review authentication activity"

else
    echo "[WARN] Failed login history unavailable."
    log_result "Failed Login History" "WARN" "UNKNOWN" "Review available authentication logs"
fi

echo ""
echo "[7] Checking SSH Security Configuration"

if command -v sshd >/dev/null 2>&1; then

    if ssh_config=$(sshd -T 2>/dev/null); then

        root_login=$(echo "$ssh_config" | awk '$1 == "permitrootlogin" {print $2}')
        password_auth=$(echo "$ssh_config" | awk '$1 == "passwordauthentication" {print $2}')
        empty_auth=$(echo "$ssh_config" | awk '$1 == "permitemptypasswords" {print $2}')

        # Check root login
        if [ "$root_login" = "no" ]; then
            echo "[PASS] SSH root login disabled."
            log_result "SSH Root Login" "PASS" "NONE" "No action required"
        else
            echo "[WARN] SSH root login setting: $root_login"
            log_result "SSH Root Login" "WARN" "HIGH" "Review direct root login policy"
        fi

        # Check password authentication
        if [ "$password_auth" = "no" ]; then
            echo "[PASS] SSH password authentication disabled."
            log_result "SSH Password Authentication" "PASS" "NONE" "No action required"
        else
            echo "[WARN] Review SSH password authentication."
            log_result "SSH Password Authentication" "WARN" "MEDIUM" "Consider key-based authentication"
        fi

        # Check empty passwords
        if [ "$empty_auth" = "no" ]; then
            echo "[PASS] SSH empty passwords disabled."
            log_result "SSH Empty Passwords" "PASS" "NONE" "No action required"
        elif [ "$empty_auth" = "yes" ]; then
            echo "[FAIL] SSH empty passwords permitted."
            log_result "SSH Empty Passwords" "FAIL" "HIGH" "Disable empty password authentication"
        else
            echo "[WARN] Unable to determine empty password policy."
            log_result "SSH Empty Passwords" "WARN" "UNKNOWN" "Inspect SSH configuration"
        fi

    else
        echo "[WARN] Unable to inspect effective SSH configuration."
        log_result "SSH Configuration" "WARN" "UNKNOWN" "Inspect SSH configuration manually"
    fi

else
    echo "[INFO] SSH server executable not found."
    log_result "SSH Server" "SKIP" "NONE" "SSH server not detected"
fi
echo ""
echo "======================================"
echo "       SECURITY AUDIT COMPLETE"
echo "======================================"
echo ""
echo "Security report saved to: $REPORT"
# Calculate audit statistics
TOTAL_CHECKS=$((PASS_COUNT + FAIL_COUNT + WARN_COUNT + INFO_COUNT + SKIP_COUNT))

ASSESSED_CHECKS=$((PASS_COUNT + FAIL_COUNT + WARN_COUNT))

# Calculate baseline security score
if [ "$ASSESSED_CHECKS" -gt 0 ]; then
    SECURITY_SCORE=$((PASS_COUNT * 100 / ASSESSED_CHECKS))
else
    SECURITY_SCORE="N/A"
fi

# Determine overall findings rating
if [ "$HIGH_COUNT" -gt 0 ]; then
    RISK_LEVEL="HIGH"
elif [ "$MEDIUM_COUNT" -gt 0 ]; then
    RISK_LEVEL="MEDIUM"
elif [ "$FAIL_COUNT" -gt 0 ] || [ "$WARN_COUNT" -gt 0 ] || [ "$SKIP_COUNT" -gt 0 ]; then
    RISK_LEVEL="REVIEW REQUIRED"
elif [ "$ASSESSED_CHECKS" -eq 0 ]; then
    RISK_LEVEL="UNKNOWN"
else
    RISK_LEVEL="LOW"
fi

# Display executive summary
echo ""
echo "======================================"
echo "       EXECUTIVE AUDIT SUMMARY"
echo "======================================"

echo "Total Results: $TOTAL_CHECKS"
echo "Passed: $PASS_COUNT"
echo "Failed: $FAIL_COUNT"
echo "Warnings: $WARN_COUNT"
echo "Informational: $INFO_COUNT"
echo "Skipped: $SKIP_COUNT"

echo ""
echo "High Severity Findings: $HIGH_COUNT"
echo "Medium Severity Findings: $MEDIUM_COUNT"
echo "Low Severity Findings: $LOW_COUNT"

echo ""
echo "Baseline Security Score: $SECURITY_SCORE"
echo "Overall Findings Rating: $RISK_LEVEL"

echo "======================================"