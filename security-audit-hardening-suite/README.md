# Security Audit and Hardening Automation Suite

A modular Bash utility for **defensive Linux security auditing**. It checks common configuration weaknesses, writes timestamped reports, and offers a limited opt-in remediation mode.

## Project structure

```text
security-audit-hardening-suite/
├── security_audit.sh
├── config/
│   └── security.conf
├── logs/
│   └── .gitkeep
└── README.md
```

## Features

The suite includes seven checks:

1. **Password aging policy** — checks `PASS_MAX_DAYS` in `/etc/login.defs`.
2. **Password quality policy** — checks `minlen` in `/etc/security/pwquality.conf`.
3. **SSH root login** — checks whether effective `PermitRootLogin` is `no`.
4. **Listening ports/services** — lists listening TCP/UDP sockets using `ss`.
5. **World-writable files** — identifies regular files writable by everyone in configured directories.
6. **Critical account-file permissions** — checks `/etc/passwd`, `/etc/group`, `/etc/shadow`, and `/etc/gshadow`.
7. **Empty password fields** — checks `/etc/shadow` when readable.

Each finding is logged with a timestamp, severity (`INFO`, `MEDIUM`, `HIGH`, or `CRITICAL`), and a description. Remediation actions are logged as well.

## Requirements

- Linux (Ubuntu/Debian or CentOS/RHEL family)
- Bash 4+
- Standard utilities: `awk`, `find`, `grep`, `sed`, `stat`, `chmod`, `cp`
- `ss` from iproute2 for the listening-socket check
- Root privileges only for full account-file checks and remediation

The audit is designed to skip checks when required tools or permissions are unavailable. No package installation is performed automatically.

## Installation

```bash
unzip security-audit-hardening-suite.zip
cd security-audit-hardening-suite
chmod +x security_audit.sh
```

## Usage

Read-only standard audit:

```bash
./security_audit.sh
```

Quick profile (scans `/etc` for world-writable files):

```bash
./security_audit.sh --profile quick
```

Thorough profile (expands the world-writable scan paths):

```bash
./security_audit.sh --profile thorough
```

Use a different policy file:

```bash
./security_audit.sh --config ./config/security.conf
```

Explicitly request the limited remediation mode:

```bash
sudo ./security_audit.sh --profile standard --remediate
```

Reports are written to `logs/audit-YYYY-MM-DD_HH-MM-SS.log`.

## Remediation behaviour and safety

Audit mode is read-only. Remediation is never automatic unless `--remediate` is supplied.

The remediation mode is intentionally limited:
- Sets the default `PASS_MAX_DAYS` value in `/etc/login.defs`.
- Configures `minlen` in `/etc/security/pwquality.conf`. The administrator must verify that the PAM stack actually uses the quality module.
- Writes an SSH drop-in setting `PermitRootLogin no`; validates the SSH configuration when `sshd` is available and attempts a service reload.
- Corrects baseline permissions on the four critical account files.

Before changing an existing file, the script creates a timestamped backup beside it. Existing user password expiry settings are not retroactively changed by editing `/etc/login.defs`.

**Important:** Review findings and backups before remediation. Keep an existing non-root administrative SSH session open while validating SSH changes. The tool does not automatically change firewall rules, stop network services, or bulk-change permissions on world-writable files because those actions can interrupt legitimate services or break applications.

## Configuration

Edit `config/security.conf` to customize:
- `MAX_PASSWORD_DAYS`
- `MIN_PASSWORD_LENGTH`
- `SCAN_PATHS`
- `WORLD_WRITABLE_LIMIT`

The configuration file is sourced as Bash. Only use a configuration file you trust.

## Testing

Syntax-check the script:

```bash
bash -n security_audit.sh
```

Run the read-only audit:

```bash
./security_audit.sh --profile quick
```

Check the latest report:

```bash
ls -lt logs/
cat logs/audit-*.log
```

For full account checks, run the audit with appropriate privileges on a disposable Linux VM or test machine first.

## Limitations

- This is a baseline checker, not a vulnerability scanner or compliance certification tool.
- A listening port is reported for administrator review; the script does not decide whether a service is unauthorized.
- World-writable files are identified but not automatically changed.
- Password-quality enforcement depends on PAM integration and distribution configuration.
- SSH configuration precedence can vary by distribution and existing `Include` directives.
- The tool should be tested against the target distribution before production use.

## Concepts demonstrated

Bash functions, arrays, conditionals, loops, command-line argument parsing, external Linux commands, configuration files, logging, backups, permission checks, and opt-in remediation.

## Reference

- GNU Bash Reference Manual: https://www.gnu.org/software/bash/manual/
