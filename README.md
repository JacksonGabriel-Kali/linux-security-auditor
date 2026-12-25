# Linux Security Auditor

## Overview

A Bash-based security auditing tool designed to identify
potential security weaknesses in Linux environments,
automate security assessments, and generate structured
reports mapped to NIST SP 800-53 Revision 5 controls.

This project demonstrates Linux system administration,
security automation, vulnerability detection, and
federal security framework familiarity.

## Features

- Operating system identification
- Privileged UID-0 account detection
- Empty password field detection
- Critical system file permission auditing
- Listening network socket enumeration
- Failed authentication history inspection
- SSH security configuration auditing
- Automated CSV report generation
- Security scoring and severity classification
- Executive audit summaries
- NIST SP 800-53 Rev. 5 control mapping
- Simulated vulnerability testing
## Project Demonstration

### Linux Security Audit

The auditor evaluates Linux system configurations
and identifies potential security weaknesses.

![Security Audit](screenshots/audit-output.png)

### Executive Audit Summary

Automated security scoring, severity classification,
and overall findings assessment.

![Executive Summary](screenshots/executive-summary.png)

### Simulated Vulnerability Detection

Demonstrates detection of unauthorized UID-0 accounts
and empty password fields using synthetic test data.

![Vulnerability Test](screenshots/Vulnerability-test.png)
## Technologies Used

- Bash
- Linux / Ubuntu
- Windows Subsystem for Linux (WSL)
- Git and GitHub
- Visual Studio Code
- NIST SP 800-53 Revision 5

## Installation

Clone the repository:

```bash
git clone https://github.com/JacksonGabriel-Kali/linux-security-auditor.git
cd linux-security-auditor
```

Run the security auditor:

```bash
sudo bash audit.sh
```

## Security Classification

| Status | Description |
|--------|-------------|
| PASS | Meets the selected security baseline |
| FAIL | Potential security weakness detected |
| WARN | Requires further investigation |
| INFO | Informational security observation |
| SKIP | Check could not be applied |

## NIST Security Control Mapping

| Control | Description |
|---------|-------------|
| AC-2 | Account Management |
| AC-3 | Access Enforcement |
| AC-6 | Least Privilege |
| AC-17 | Remote Access |
| IA-5 | Authenticator Management |
| AU-6 | Audit Record Review and Analysis |
| CM-6 | Configuration Settings |
| CM-7 | Least Functionality |

## Reporting

The auditor generates timestamped CSV reports
containing:

- Timestamp
- Security check
- Status
- Severity
- Recommendation
- Associated NIST controls

Reports are stored locally in the reports directory
and excluded from Git version control.

## Vulnerability Testing

Synthetic account files are included in the tests
directory to evaluate privileged account detection
and empty password detection without modifying
actual system accounts.

### Secure Configuration Test

```bash
sudo env AUDIT_PASSWD_FILE=tests/secure_passwd.txt AUDIT_SHADOW_FILE=tests/secure_shadow.txt bash audit.sh
```

### Insecure Configuration Test

```bash
sudo env AUDIT_PASSWD_FILE=tests/insecure_passwd.txt AUDIT_SHADOW_FILE=tests/insecure_shadow.txt bash audit.sh
```

## Limitations

- Designed primarily for Linux environments.
- Some checks may be unavailable in WSL.
- Security scores use a project-defined methodology.
- NIST mappings do not establish formal compliance.
- Synthetic testing covers selected account checks.
- The auditor does not automatically remediate findings.

## Future Improvements

- Automated regression testing
- HTML security dashboards
- Additional Linux distribution support
- Expanded security control coverage
- Configurable security baselines

## Author

Jackson Gabriel

Virginia Tech | Cybersecurity

Interests: Cyber Operations, Security Automation,
Vulnerability Assessment, and Federal Cybersecurity.

## Disclaimer

This tool is intended for educational purposes and
authorized security assessments only.