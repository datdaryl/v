#!/usr/bin/env bash
#
# safe-package-install.sh - Sandbox, scan, and (conditionally) install npm/pip packages.
#
# Usage: ./safe-package-install.sh <npm|pip> <package-name> [package-name ...]
#
set -uo pipefail

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
SCRIPT_NAME="$(basename "$0")"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
SANDBOX_ROOT="/tmp/safe-pkg-install"
SANDBOX_DIR="${SANDBOX_ROOT}/${TIMESTAMP}-$$"
LOG_DIR="${HOME}/.safe-package-install/logs"
LOG_FILE="${LOG_DIR}/scan-${TIMESTAMP}-$$.log"
LIB_DIR="${HOME}/.safe-package-install/lib"   # persistent install destination

BASE64_MIN_LEN=200
FAILED=0

mkdir -p "$LOG_DIR" "$LIB_DIR"

log() {
    local level="$1"; shift
    local msg="$*"
    printf '[%s] [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$level" "$msg" | tee -a "$LOG_FILE"
}

fail_check() {
    FAILED=1
    log "FAIL" "$*"
}

usage() {
    echo "Usage: ${SCRIPT_NAME} <npm|pip> <package-name> [package-name ...]" >&2
    exit 1
}

# ----------------------------------------------------------------------------
# Argument parsing
# ----------------------------------------------------------------------------
if [[ $# -lt 2 ]]; then
    usage
fi

PKG_MANAGER="$1"; shift
PACKAGES=("$@")

case "$PKG_MANAGER" in
    npm|pip) ;;
    *)
        echo "Error: package manager must be 'npm' or 'pip'" >&2
        usage
        ;;
esac

log "INFO" "=== safe-package-install run started ==="
log "INFO" "Package manager: ${PKG_MANAGER}"
log "INFO" "Packages: ${PACKAGES[*]}"
log "INFO" "Sandbox: ${SANDBOX_DIR}"
log "INFO" "Log file: ${LOG_FILE}"

# ----------------------------------------------------------------------------
# 1. Isolated sandbox setup
# ----------------------------------------------------------------------------
mkdir -p "$SANDBOX_DIR"
if [[ ! -d "$SANDBOX_DIR" ]]; then
    log "ERROR" "Could not create sandbox directory ${SANDBOX_DIR}"
    exit 1
fi

cleanup_sandbox() {
    if [[ "$FAILED" -eq 0 ]]; then
        log "INFO" "All checks passed - removing sandbox ${SANDBOX_DIR}"
        rm -rf "$SANDBOX_DIR"
    else
        log "WARN" "Checks failed - preserving sandbox for inspection: ${SANDBOX_DIR}"
    fi
}
trap cleanup_sandbox EXIT

# ----------------------------------------------------------------------------
# 2. Download packages into sandbox (never touch real environment)
# ----------------------------------------------------------------------------
download_packages() {
    log "INFO" "--- Downloading packages into sandbox ---"
    case "$PKG_MANAGER" in
        npm)
            if ! command -v npm >/dev/null 2>&1; then
                log "ERROR" "npm not found on PATH"
                return 1
            fi
            (
                cd "$SANDBOX_DIR" || exit 1
                npm init -y >/dev/null 2>&1
                npm install --prefix "$SANDBOX_DIR" --ignore-scripts --no-save "${PACKAGES[@]}" \
                    >>"$LOG_FILE" 2>&1
            )
            ;;
        pip)
            if ! command -v pip >/dev/null 2>&1 && ! command -v pip3 >/dev/null 2>&1; then
                log "ERROR" "pip not found on PATH"
                return 1
            fi
            local pip_bin
            pip_bin="$(command -v pip3 || command -v pip)"
            "$pip_bin" download --no-deps --dest "$SANDBOX_DIR" "${PACKAGES[@]}" \
                >>"$LOG_FILE" 2>&1
            ;;
    esac
}

if ! download_packages; then
    fail_check "Download step failed for one or more packages"
fi

# Sanity check: sandbox actually has content to scan.
if [[ -z "$(ls -A "$SANDBOX_DIR" 2>/dev/null)" ]]; then
    fail_check "Sandbox is empty after download - nothing to scan"
fi

# ----------------------------------------------------------------------------
# 3. ClamAV scan
# ----------------------------------------------------------------------------
run_clamav_scan() {
    log "INFO" "--- Running ClamAV scan ---"
    if ! command -v clamscan >/dev/null 2>&1; then
        log "WARN" "clamscan not installed - skipping ClamAV scan"
        return 0
    fi
    if clamscan -r --infected --log="${LOG_FILE}.clamav" "$SANDBOX_DIR" >>"$LOG_FILE" 2>&1; then
        log "INFO" "ClamAV scan clean"
        return 0
    else
        local rc=$?
        if [[ $rc -eq 1 ]]; then
            fail_check "ClamAV detected infected file(s) - see ${LOG_FILE}.clamav"
        else
            log "WARN" "ClamAV scan returned error code ${rc} (non-detection error)"
        fi
        return 1
    fi
}
run_clamav_scan

# ----------------------------------------------------------------------------
# 4. Base64 payload sweep
# ----------------------------------------------------------------------------
run_base64_sweep() {
    log "INFO" "--- Sweeping for base64-encoded payloads (> ${BASE64_MIN_LEN} chars) ---"
    local hits
    hits="$(grep -rEno "[A-Za-z0-9+/]{${BASE64_MIN_LEN},}={0,2}" "$SANDBOX_DIR" 2>/dev/null | head -50)"
    if [[ -n "$hits" ]]; then
        fail_check "Suspicious long base64-like strings found"
        log "WARN" "Base64 sweep matches (truncated):"
        echo "$hits" | tee -a "$LOG_FILE" >/dev/null
    else
        log "INFO" "No suspicious base64 payloads found"
    fi
}
run_base64_sweep

# ----------------------------------------------------------------------------
# 5. Static analysis
# ----------------------------------------------------------------------------
run_static_analysis() {
    log "INFO" "--- Running static analysis ---"

    local ip_hits
    ip_hits="$(grep -rEno '([0-9]{1,3}\.){3}[0-9]{1,3}' "$SANDBOX_DIR" 2>/dev/null \
        | grep -Ev '\b(0\.0\.0\.0|127\.0\.0\.1|255\.255\.255\.255)\b' | head -50)"
    if [[ -n "$ip_hits" ]]; then
        fail_check "Hardcoded IP address(es) found"
        echo "$ip_hits" | tee -a "$LOG_FILE" >/dev/null
    fi

    local url_hits
    url_hits="$(grep -rEno 'https?://[a-zA-Z0-9./?=_%:-]+' "$SANDBOX_DIR" 2>/dev/null | head -100)"
    if [[ -n "$url_hits" ]]; then
        log "INFO" "URLs referenced in package (informational):"
        echo "$url_hits" | tee -a "$LOG_FILE" >/dev/null
    fi

    local eval_hits
    eval_hits="$(grep -rEno '\beval[[:space:]]*\(' "$SANDBOX_DIR" 2>/dev/null | head -50)"
    if [[ -n "$eval_hits" ]]; then
        fail_check "eval() call(s) found"
        echo "$eval_hits" | tee -a "$LOG_FILE" >/dev/null
    fi

    if [[ "$PKG_MANAGER" == "npm" ]]; then
        local hook_hits
        hook_hits="$(grep -rEno '"(pre|post)?install"[[:space:]]*:' "$SANDBOX_DIR" 2>/dev/null | head -50)"
        if [[ -n "$hook_hits" ]]; then
            fail_check "install/postinstall lifecycle hook(s) found in package.json"
            echo "$hook_hits" | tee -a "$LOG_FILE" >/dev/null
        fi
    fi

    local webhook_hits
    webhook_hits="$(grep -rEno 'https?://[^"'"'"' ]*(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com)[^"'"'"' ]*' \
        "$SANDBOX_DIR" 2>/dev/null | head -50)"
    if [[ -n "$webhook_hits" ]]; then
        fail_check "Discord/Telegram/Slack webhook URL(s) found"
        echo "$webhook_hits" | tee -a "$LOG_FILE" >/dev/null
    fi

    local env_hits
    env_hits="$(grep -rEno '(process\.env|os\.environ|os\.getenv)[^;]{0,80}' "$SANDBOX_DIR" 2>/dev/null | head -50)"
    if [[ -n "$env_hits" ]]; then
        log "WARN" "Environment variable access found (review for exfiltration):"
        echo "$env_hits" | tee -a "$LOG_FILE" >/dev/null
    fi

    log "INFO" "Static analysis complete"
}
run_static_analysis

# ----------------------------------------------------------------------------
# 6. GuardDog behavioral analysis (optional)
# ----------------------------------------------------------------------------
run_guarddog() {
    log "INFO" "--- Running GuardDog behavioral analysis ---"
    if ! command -v guarddog >/dev/null 2>&1; then
        log "WARN" "guarddog not installed - skipping"
        return 0
    fi
    local ecosystem
    [[ "$PKG_MANAGER" == "npm" ]] && ecosystem="npm" || ecosystem="pypi"
    for pkg in "${PACKAGES[@]}"; do
        if ! guarddog "$ecosystem" scan "$pkg" >>"$LOG_FILE" 2>&1; then
            fail_check "GuardDog flagged issues for package: ${pkg}"
        fi
    done
}
run_guarddog

# ----------------------------------------------------------------------------
# 7. Supply-chain checks (Socket for npm, pip-audit for pip)
# ----------------------------------------------------------------------------
run_supply_chain_check() {
    log "INFO" "--- Running supply-chain checks ---"
    if [[ "$PKG_MANAGER" == "npm" ]]; then
        if command -v socket >/dev/null 2>&1; then
            (
                cd "$SANDBOX_DIR" || exit 1
                if ! socket npm audit >>"$LOG_FILE" 2>&1; then
                    fail_check "Socket flagged supply-chain issues"
                fi
            )
        else
            log "WARN" "socket CLI not installed - skipping Socket check"
        fi
    else
        if command -v pip-audit >/dev/null 2>&1; then
            if ! pip-audit --requirement <(printf '%s\n' "${PACKAGES[@]}") >>"$LOG_FILE" 2>&1; then
                fail_check "pip-audit flagged vulnerabilities"
            fi
        else
            log "WARN" "pip-audit not installed - skipping pip-audit check"
        fi
    fi
}
run_supply_chain_check

# ----------------------------------------------------------------------------
# 8. Conditional persistent install
# ----------------------------------------------------------------------------
install_if_clean() {
    if [[ "$FAILED" -ne 0 ]]; then
        log "ERROR" "One or more checks FAILED. Refusing to install. Sandbox preserved at: ${SANDBOX_DIR}"
        return 1
    fi

    log "INFO" "--- All checks passed - installing to persistent lib directory ---"
    case "$PKG_MANAGER" in
        npm)
            mkdir -p "$LIB_DIR/npm"
            (
                cd "$LIB_DIR/npm" || exit 1
                [[ -f package.json ]] || npm init -y >/dev/null 2>&1
                npm install --prefix "$LIB_DIR/npm" "${PACKAGES[@]}" >>"$LOG_FILE" 2>&1
            )
            ;;
        pip)
            mkdir -p "$LIB_DIR/pip"
            local pip_bin
            pip_bin="$(command -v pip3 || command -v pip)"
            "$pip_bin" install --target "$LIB_DIR/pip" "${PACKAGES[@]}" >>"$LOG_FILE" 2>&1
            ;;
    esac
    log "INFO" "Install complete: ${LIB_DIR}/${PKG_MANAGER}"
}

install_if_clean
RESULT=$?

log "INFO" "=== safe-package-install run finished (exit code: ${RESULT}) ==="
exit "$RESULT"
