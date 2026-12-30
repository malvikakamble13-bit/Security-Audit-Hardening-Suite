#!/usr/bin/env bash
# Security Audit and Hardening Automation Suite
# Defensive local auditing for Linux systems. Audit mode is read-only.
set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/config/security.conf"
LOG_DIR="${SCRIPT_DIR}/logs"
PROFILE="standard"
REMEDIATE=0
REPORT_FILE=""
TIMESTAMP="$(date '+%Y-%m-%d_%H-%M-%S')"

# Defaults; overridden by config/security.conf.
MAX_PASSWORD_DAYS=90
MIN_PASSWORD_LENGTH=12
SCAN_PATHS=(/etc /var/www /opt)
WORLD_WRITABLE_LIMIT=50

usage() {
  cat <<'USAGE'
Usage: sudo ./security_audit.sh [options]

Options:
  -p, --profile NAME   Scan profile: quick, standard, or thorough
  -r, --remediate      Apply the limited, documented safe fixes
  -c, --config FILE    Use a custom configuration file
  -h, --help           Show this help

Examples:
  ./security_audit.sh
  ./security_audit.sh --profile quick
  sudo ./security_audit.sh --profile standard --remediate

Audit mode is read-only. Remediation requires explicit --remediate and root.
USAGE
}

log() {
  local severity="$1"; shift
  local message="$*"
  local line
  line="$(date '+%Y-%m-%d %H:%M:%S') | ${severity} | ${message}"
  printf '%s\n' "$line" | tee -a "$REPORT_FILE"
}

pass() { log "INFO" "PASS: $*"; }
warn() { log "MEDIUM" "FINDING: $*"; }
high() { log "HIGH" "FINDING: $*"; }
critical() { log "CRITICAL" "FINDING: $*"; }

load_config() {
  if [[ ! -f "$CONFIG_FILE" ]]; then
    printf 'Configuration file not found: %s\n' "$CONFIG_FILE" >&2
    exit 1
  fi
  # Config is a trusted local shell-style file maintained by the administrator.
  # shellcheck source=/dev/null
  source "$CONFIG_FILE"
}

parse_args() {
  while (($#)); do
    case "$1" in
      -p|--profile)
        [[ $# -ge 2 ]] || { echo "Missing profile name" >&2; exit 2; }
        PROFILE="$2"; shift 2 ;;
      -r|--remediate) REMEDIATE=1; shift ;;
      -c|--config)
        [[ $# -ge 2 ]] || { echo "Missing config path" >&2; exit 2; }
        CONFIG_FILE="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
    esac
  done
  case "$PROFILE" in quick|standard|thorough) ;; *) echo "Invalid profile: $PROFILE" >&2; exit 2 ;; esac
  if (( REMEDIATE )) && (( EUID != 0 )); then
    echo "Remediation requires root. Re-run with sudo after reviewing the README." >&2
    exit 1
  fi
}

backup_file() {
  local file="$1"
  if [[ -f "$file" ]]; then
    cp -a -- "$file" "${file}.security-audit-backup-${TIMESTAMP}"
    log "INFO" "Backup created: ${file}.security-audit-backup-${TIMESTAMP}"
  fi
}

check_password_max_days() {
  local file="/etc/login.defs" value
  if [[ ! -r "$file" ]]; then warn "Cannot read $file; run audit with sufficient privileges."; return; fi
  value="$(awk '$1=="PASS_MAX_DAYS" {print $2; exit}' "$file" || true)"
  if [[ "$value" =~ ^[0-9]+$ ]] && (( value <= MAX_PASSWORD_DAYS )); then
    pass "PASS_MAX_DAYS is ${value} (policy maximum ${MAX_PASSWORD_DAYS})."
  else
    warn "PASS_MAX_DAYS is unset or exceeds ${MAX_PASSWORD_DAYS} days."
    if (( REMEDIATE )); then
      backup_file "$file"
      if grep -qE '^[[:space:]]*PASS_MAX_DAYS[[:space:]]+' "$file"; then
        sed -i -E "s/^[[:space:]]*PASS_MAX_DAYS[[:space:]]+.*/PASS_MAX_DAYS   ${MAX_PASSWORD_DAYS}/" "$file"
      else
        printf '\nPASS_MAX_DAYS   %s\n' "$MAX_PASSWORD_DAYS" >> "$file"
      fi
      log "INFO" "Remediation: set default PASS_MAX_DAYS to ${MAX_PASSWORD_DAYS}; existing accounts may need separate review."
    fi
  fi
}

check_password_length() {
  local file="/etc/security/pwquality.conf" value=""
  if [[ -r "$file" ]]; then
    value="$(awk -F= '/^[[:space:]]*minlen[[:space:]]*=/ {gsub(/[[:space:]]/,"",$2); print $2; exit}' "$file" || true)"
  fi
  if [[ "$value" =~ ^[0-9]+$ ]] && (( value >= MIN_PASSWORD_LENGTH )); then
    pass "Password quality minlen is ${value} (policy minimum ${MIN_PASSWORD_LENGTH})."
  else
    warn "Password quality minlen is unset or below ${MIN_PASSWORD_LENGTH} in $file."
    if (( REMEDIATE )); then
      if [[ -e "$file" ]]; then backup_file "$file"; else mkdir -p "$(dirname "$file")"; touch "$file"; fi
      if grep -qE '^[[:space:]]*#?[[:space:]]*minlen[[:space:]]*=' "$file"; then
        sed -i -E "s/^[[:space:]]*#?[[:space:]]*minlen[[:space:]]*=.*/minlen = ${MIN_PASSWORD_LENGTH}/" "$file"
      else
        printf '\nminlen = %s\n' "$MIN_PASSWORD_LENGTH" >> "$file"
      fi
      log "INFO" "Remediation: configured password-quality minimum length ${MIN_PASSWORD_LENGTH}; PAM integration must be verified by an administrator."
    fi
  fi
}

get_sshd_value() {
  local key="$1" conf="/etc/ssh/sshd_config"
  if command -v sshd >/dev/null 2>&1; then
    sshd -T 2>/dev/null | awk -v k="$key" '$1==k {print $2; exit}'
  elif [[ -r "$conf" ]]; then
    awk -v k="$key" 'tolower($1)==tolower(k) && $1 !~ /^#/ {v=$2} END {print tolower(v)}' "$conf"
  fi
}

check_root_ssh() {
  local value
  value="$(get_sshd_value permitrootlogin || true)"
  if [[ "$value" == "no" ]]; then
    pass "SSH root login is disabled."
  else
    high "SSH PermitRootLogin is '${value:-unknown}', not 'no'."
    if (( REMEDIATE )); then
      local dropin="/etc/ssh/sshd_config.d/99-security-audit.conf"
      mkdir -p /etc/ssh/sshd_config.d
      backup_file "$dropin"
      printf '%s\n' '# Managed by Security Audit and Hardening Suite' 'PermitRootLogin no' > "$dropin"
      if command -v sshd >/dev/null 2>&1 && sshd -t; then
        if command -v systemctl >/dev/null 2>&1; then
          systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
        fi
        log "INFO" "Remediation: configured PermitRootLogin no. Verify SSH access using a non-root account."
      else
        log "HIGH" "SSH configuration was written but could not be validated/reloaded. Review manually before restarting SSH."
      fi
    fi
  fi
}

check_listening_ports() {
  if command -v ss >/dev/null 2>&1; then
    local output
    output="$(ss -tuln 2>/dev/null | awk 'NR>1 {print $1, $5}' | sort -u || true)"
    if [[ -n "$output" ]]; then
      warn "Listening network sockets (review whether each service is required):"
      while IFS= read -r line; do log "INFO" "LISTENER: $line"; done <<< "$output"
    else
      pass "No listening TCP/UDP sockets reported by ss."
    fi
  else
    warn "Command 'ss' unavailable; open-port check skipped."
  fi
}

check_world_writable() {
  local paths=()
  if [[ "$PROFILE" == "quick" ]]; then
    paths=(/etc)
  elif [[ "$PROFILE" == "standard" ]]; then
    paths=("${SCAN_PATHS[@]}")
  else
    paths=(/etc /var /opt /usr/local)
  fi
  local found=0
  local path
  for path in "${paths[@]}"; do
    [[ -d "$path" ]] || continue
    while IFS= read -r -d '' file; do
      ((found+=1))
      if (( found <= WORLD_WRITABLE_LIMIT )); then
        high "World-writable file: $file"
      fi
    done < <(find "$path" -xdev -type f -perm -0002 -print0 2>/dev/null)
  done
  if (( found == 0 )); then pass "No world-writable regular files found in selected scan paths."
  elif (( found > WORLD_WRITABLE_LIMIT )); then warn "Additional world-writable files omitted: $((found-WORLD_WRITABLE_LIMIT))."
  fi
  if (( found > 0 )); then
    log "INFO" "Remediation: no automatic bulk permission changes were made; review each file owner and purpose."
  fi
}

check_critical_permissions() {
  local file mode expected
  for file in /etc/passwd /etc/group /etc/shadow /etc/gshadow; do
    [[ -e "$file" ]] || continue
    mode="$(stat -c '%a' "$file" 2>/dev/null || stat -f '%Lp' "$file" 2>/dev/null || echo unknown)"
    case "$file" in
      */shadow|*/gshadow) expected="600" ;;
      *) expected="644" ;;
    esac
    if [[ "$mode" == "$expected" ]]; then
      pass "$file permissions are $mode."
    else
      high "$file permissions are $mode; expected baseline is $expected."
      if (( REMEDIATE )); then
        backup_file "$file"
        chmod "$expected" "$file"
        log "INFO" "Remediation: changed permissions on $file to $expected."
      fi
    fi
  done
}

check_empty_passwords() {
  if [[ ! -r /etc/shadow ]]; then
    warn "Cannot read /etc/shadow; empty-password account check requires root."
    return
  fi
  local users
  users="$(awk -F: '($2==""){print $1}' /etc/shadow)"
  if [[ -z "$users" ]]; then
    pass "No accounts with empty password fields found in /etc/shadow."
  else
    critical "Accounts with empty password fields require immediate administrator review: $(tr '\n' ' ' <<< "$users")"
  fi
}

main() {
  parse_args "$@"
  load_config
  mkdir -p "$LOG_DIR"
  chmod 700 "$LOG_DIR" 2>/dev/null || true
  REPORT_FILE="${LOG_DIR}/audit-${TIMESTAMP}.log"
  touch "$REPORT_FILE"
  chmod 600 "$REPORT_FILE" 2>/dev/null || true

  log "INFO" "Starting security audit. Profile=$PROFILE Remediation=$REMEDIATE Host=$(hostname)"
  log "INFO" "Report: $REPORT_FILE"
  check_password_max_days
  check_password_length
  check_root_ssh
  check_listening_ports
  check_world_writable
  check_critical_permissions
  check_empty_passwords
  log "INFO" "Audit completed."
  printf '\nReport saved to: %s\n' "$REPORT_FILE"
}

main "$@"
