# Security Audit and Hardening Automation Suite

## Project Overview

The **Security Audit and Hardening Automation Suite** is a Linux security automation tool developed using Bash scripting. It helps system administrators identify common security vulnerabilities, detect system misconfigurations, and apply selected security hardening measures.

The tool automates security auditing, generates timestamped reports, and supports configurable security policies.

## Objectives

- Automate Linux system security auditing.
- Identify common security weaknesses and misconfigurations.
- Check password policies and SSH security settings.
- Detect open network ports and world-writable files.
- Generate detailed security logs with severity levels.
- Provide optional automated remediation.
- Support reusable security policies through configuration files.

## Technologies Used

| Technology | Purpose |
|---|---|
| Bash | Automation scripting |
| Linux | Operating system |
| SSH | Remote access security checks |
| AWK and SED | Configuration processing |
| GREP and FIND | Security checks |
| CHMOD and STAT | File permission auditing |

## Project Structure

```text
Security-Audit-Hardening-Suite/
│
├── security_audit.sh
│
├── config/
│   └── security.conf
│
├── logs/
│   └── .gitkeep
│
└── README.md
```

## Security Checks Implemented

The suite performs seven security checks:

1. **Password Aging Policy:** Checks the maximum password age configured in Linux.
2. **Password Quality Policy:** Checks the minimum password length configuration.
3. **SSH Root Login:** Identifies whether direct root login through SSH is disabled.
4. **Open Port Detection:** Lists active listening TCP and UDP sockets.
5. **World-Writable File Detection:** Identifies files that can be modified by all users.
6. **File Permission Audit:** Checks permissions of important Linux account files.
7. **Empty Password Detection:** Identifies accounts with empty password fields when the shadow file is accessible.

## Installation and Execution

### Step 1: Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### Step 2: Enter the Project Directory

```bash
cd Security-Audit-Hardening-Suite
```

If the project is inside a nested folder, enter that folder first.

### Step 3: Give Execution Permission

```bash
chmod +x security_audit.sh
```

### Step 4: Run the Security Audit

```bash
./security_audit.sh
```

For complete account-file checks, use appropriate administrator privileges.

## Available Scan Profiles

```bash
./security_audit.sh --profile quick
```

```bash
./security_audit.sh --profile standard
```

```bash
./security_audit.sh --profile thorough
```

- Quick: Scans a smaller set of directories.
- Standard: Uses configured scan directories.
- Thorough: Expands the directory scan.

## Remediation Mode

The suite provides an optional remediation mode to apply selected security configurations.

```bash
sudo ./security_audit.sh --profile standard --remediate
```

Remediation includes selected password policy configuration, SSH root-login hardening, and critical account-file permission corrections.

The script creates backups of existing configuration files before modifying them.

**Note:** Always review findings and backups before applying changes to a production system.

## Configuration

Security policies can be customized through:

`config/security.conf`

The configuration file includes:

- Maximum password age.
- Minimum password length.
- Directories to scan.
- Maximum number of world-writable findings displayed.

## Logging and Reporting

The automation suite generates timestamped audit reports.

Each log entry contains:

- Date and time.
- Severity level.
- Security finding.
- Remediation information, where applicable.

Reports are stored in the `logs/` directory.

## Testing

Check Bash syntax:

```bash
bash -n security_audit.sh
```

Run a quick audit:

```bash
./security_audit.sh --profile quick
```

View generated reports:

```bash
ls -lt logs/
```

## Real-World Applications

- Linux server security auditing.
- System administration.
- Security configuration monitoring.
- Baseline security hardening.
- Identifying common system misconfigurations.

## Limitations

- The tool performs baseline security checks and is not a complete vulnerability scanner.
- Some checks require administrator privileges.
- Password quality enforcement depends on the system's PAM configuration.
- Listening ports require administrator review.
- Bulk permission changes are intentionally not automated.

## Conclusion

The Security Audit and Hardening Automation Suite demonstrates how Bash scripting can automate repetitive Linux security auditing tasks.

It improves the consistency of security checks, provides structured reporting, and offers controlled remediation options for common security misconfigurations.

**Developed as a Linux Security Automation Project.**
