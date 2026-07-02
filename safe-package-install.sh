#!/usr/bin/env bash
#
# safe-package-install.sh — sandbox, scan, and vet npm/pip packages before
# installing them into a persistent location.
#
# Usage: ./safe-package-install.sh <npm|pip> <package-name> [package-name...]

set -u
set -o pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

PKG_MANAGER="${1:-}"
shift || true
PACKAGES=("$@")

LIB_DIR="${SAFE_INSTALL_LIB_DIR:-$HOME/.safe-package-install/lib}"
LOG_DIR="${SAFE_INSTALL_LOG_DIR:-$HOME/.safe-package-install/logs}"
BASE64_MIN_LEN="${SAFE_INSTALL_BASE64_MIN_LEN:-200}"

# Well-known transitive build-tooling packages whose known-legitimate use of
# eval/env/postinstall would otherwise drown real findings in noise. This is
# NOT applied to the packages being installed themselves, only to their
# transitive deps, and can be extended (not replaced) via
# SAFE_INSTALL_TRUSTED_DEPS="foo,bar".
DEFAULT_TRUSTED_DEPS="webpack,eslint-scope,ajv,ajv-keywords,esbuild,dotenv,source-map-support,source-map,source-map-js,terser,terser-webpack-plugin,cross-spawn,which,isexe,graceful-fs,yallist,prettier,schema-utils,watchpack,kleur,path-key,baseline-browser-mapping,neo-async,stackframe,error-stack-parser,es-module-lexer,fast-deep-equal,tr46,whatwg-url,@xtuc,recast,esprima,loader-runner,@types"
TRUSTED_DEPS="${DEFAULT_TRUSTED_DEPS}${SAFE_INSTALL_TRUSTED_DEPS:+,${SAFE_INSTALL_TRUSTED_DEPS}}"

# grep excludes applied to every content scan: non-code / doc / lockfile /
# minified noise that generates false positives without carrying much signal.
NOISE_EXCLUDES=(
    --exclude="*.md" --exclude="README*" --exclude="CHANGELOG*" --exclude="LICENSE*"
    --exclude="*.d.ts" --exclude="*.min.js" --exclude="*.min.mjs" --exclude="*.min.cjs"
    --exclude="package-lock.json" --exclude=".package-lock.json"
    --exclude-dir="test" --exclude-dir="tests" --exclude-dir="__tests__"
)
IFS=',' read -ra _trusted_arr <<<"$TRUSTED_DEPS"
for _dep in "${_trusted_arr[@]}"; do
    [[ -n "$_dep" ]] && NOISE_EXCLUDES+=(--exclude-dir="$_dep")
done

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
SANDBOX_ROOT="$(mktemp -d "/tmp/safe-pkg-sandbox.XXXXXXXX")"
SANDBOX_DIR="${SANDBOX_ROOT}/sandbox"
LOG_FILE="${LOG_DIR}/scan-${TIMESTAMP}.log"

mkdir -p "$SANDBOX_DIR" "$LIB_DIR" "$LOG_DIR"

FAILED=0
FAIL_REASONS=()

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

log() {
    local level="$1"; shift
    local msg="$*"
    local line
    line="[$(date '+%Y-%m-%d %H:%M:%S')] [${level}] ${msg}"
    echo "$line" | tee -a "$LOG_FILE"
}

fail() {
    FAILED=1
    FAIL_REASONS+=("$1")
    log "FAIL" "$1"
}

# ---------------------------------------------------------------------------
# Arg validation
# ---------------------------------------------------------------------------

usage() {
    echo "Usage: $0 <npm|pip> <package-name> [package-name...]" >&2
    exit 1
}

if [[ -z "$PKG_MANAGER" || ${#PACKAGES[@]} -eq 0 ]]; then
    usage
fi

if [[ "$PKG_MANAGER" != "npm" && "$PKG_MANAGER" != "pip" ]]; then
    echo "Error: package manager must be 'npm' or 'pip'" >&2
    usage
fi

log "INFO" "=== safe-package-install run started ==="
log "INFO" "Package manager: ${PKG_MANAGER}"
log "INFO" "Packages: ${PACKAGES[*]}"
log "INFO" "Sandbox: ${SANDBOX_DIR}"
log "INFO" "Log file: ${LOG_FILE}"

# ---------------------------------------------------------------------------
# Step 1: Download to isolated sandbox (never touches real environment)
# ---------------------------------------------------------------------------

download_packages() {
    log "INFO" "--- Step 1: Downloading packages into sandbox ---"

    if [[ "$PKG_MANAGER" == "npm" ]]; then
        (
            cd "$SANDBOX_DIR" || exit 1
            npm init -y >/dev/null 2>&1
            npm install \
                --prefix "$SANDBOX_DIR" \
                --ignore-scripts \
                --no-audit \
                --no-fund \
                "${PACKAGES[@]}" >>"$LOG_FILE" 2>&1
        )
        local rc=$?
        if [[ $rc -ne 0 ]]; then
            fail "npm download failed (exit ${rc})"
            return 1
        fi
    else
        pip download \
            --no-deps --no-binary :none: \
            -d "$SANDBOX_DIR" \
            "${PACKAGES[@]}" >>"$LOG_FILE" 2>&1
        local rc=$?
        if [[ $rc -ne 0 ]]; then
            fail "pip download failed (exit ${rc})"
            return 1
        fi
        # Also grab wheels for a fuller picture (some packages are wheel-only)
        pip download \
            --no-deps \
            -d "$SANDBOX_DIR" \
            "${PACKAGES[@]}" >>"$LOG_FILE" 2>&1 || true
        # Extract downloaded archives so static analysis can inspect contents
        (
            cd "$SANDBOX_DIR" || exit 0
            for f in *.tar.gz *.tgz *.zip *.whl; do
                [[ -e "$f" ]] || continue
                case "$f" in
                    *.whl|*.zip) unzip -o -q "$f" -d "extracted/${f}.d" 2>/dev/null ;;
                    *.tar.gz|*.tgz) mkdir -p "extracted/${f}.d" && tar -xzf "$f" -C "extracted/${f}.d" 2>/dev/null ;;
                esac
            done
        )
    fi

    log "INFO" "Download complete."
    return 0
}

# ---------------------------------------------------------------------------
# Step 2: ClamAV scan
# ---------------------------------------------------------------------------

run_clamav_scan() {
    log "INFO" "--- Step 2: ClamAV scan ---"
    if ! command -v clamscan >/dev/null 2>&1; then
        log "WARN" "clamscan not found; skipping ClamAV scan (install clamav to enable)."
        return 0
    fi

    local out
    out="$(clamscan -r --infected --no-summary "$SANDBOX_DIR" 2>&1)"
    echo "$out" >>"$LOG_FILE"

    if echo "$out" | grep -qi "FOUND"; then
        fail "ClamAV detected infected files:\n${out}"
        return 1
    fi

    log "INFO" "ClamAV scan clean."
    return 0
}

# ---------------------------------------------------------------------------
# Step 3: Base64 payload sweep
# ---------------------------------------------------------------------------

sweep_base64() {
    log "INFO" "--- Step 3: Base64 payload sweep (>${BASE64_MIN_LEN} chars) ---"
    local pattern="[A-Za-z0-9+/]{${BASE64_MIN_LEN},}={0,2}"
    local hits
    hits="$(grep -rEIl "${NOISE_EXCLUDES[@]}" "$pattern" "$SANDBOX_DIR" 2>/dev/null)"

    if [[ -n "$hits" ]]; then
        fail "Long base64-like strings found in: $(echo "$hits" | tr '\n' ' ')"
        echo "$hits" >>"$LOG_FILE"
        return 1
    fi

    log "INFO" "No suspicious base64 payloads found."
    return 0
}

# ---------------------------------------------------------------------------
# Step 4: Static analysis
# ---------------------------------------------------------------------------

static_analysis() {
    log "INFO" "--- Step 4: Static analysis ---"
    local issues_found=0

    # Hardcoded IPs
    local ip_hits
    ip_hits="$(grep -rEIn "${NOISE_EXCLUDES[@]}" '\b(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\b' "$SANDBOX_DIR" 2>/dev/null | grep -Ev '0\.0\.0\.0|127\.0\.0\.1|255\.255\.255\.255' | grep -Ev 'viewBox|[[:space:]]d:[[:space:]]*"M|[[:space:]]d="M' | grep -Pv '^[^:]+:\d+:\s*(//|\*|#)' | head -50)"
    if [[ -n "$ip_hits" ]]; then
        issues_found=1
        fail "Hardcoded IP addresses found"
        echo "$ip_hits" >>"$LOG_FILE"
    fi

    # Suspicious URLs (raw IP URLs, url shorteners, pastebin-style)
    local url_hits
    url_hits="$(grep -rEIl "${NOISE_EXCLUDES[@]}" 'https?://(bit\.ly|tinyurl\.com|t\.co|pastebin\.com|raw\.githubusercontent\.com|ngrok\.io|([0-9]{1,3}\.){3}[0-9]{1,3})' "$SANDBOX_DIR" 2>/dev/null)"
    if [[ -n "$url_hits" ]]; then
        issues_found=1
        fail "Suspicious URLs found in: $(echo "$url_hits" | tr '\n' ' ')"
        echo "$url_hits" >>"$LOG_FILE"
    fi

    # eval() calls
    local eval_hits
    eval_hits="$(grep -rEIl "${NOISE_EXCLUDES[@]}" '\beval[[:space:]]*\(' "$SANDBOX_DIR" 2>/dev/null)"
    if [[ -n "$eval_hits" ]]; then
        issues_found=1
        fail "eval() calls found in: $(echo "$eval_hits" | tr '\n' ' ')"
        echo "$eval_hits" >>"$LOG_FILE"
    fi

    # postinstall / preinstall hooks (npm) — only flag when the hook itself
    # runs something suspicious (remote fetch, shell-out, obfuscation, encoded
    # payload); a bare "postinstall": "node install.js" is routine.
    if [[ "$PKG_MANAGER" == "npm" ]]; then
        local hook_hits
        hook_hits="$(grep -rEIl "${NOISE_EXCLUDES[@]}" '"(pre|post)(install|publish|pack)"[[:space:]]*:[[:space:]]*"[^"]*(curl |wget |bash -c|sh -c|base64|eval\(|Invoke-WebRequest|powershell|nc -e|/dev/tcp/)' "$SANDBOX_DIR" --include="package.json" 2>/dev/null)"
        if [[ -n "$hook_hits" ]]; then
            issues_found=1
            fail "Suspicious install lifecycle hook command found in: $(echo "$hook_hits" | tr '\n' ' ')"
            echo "$hook_hits" >>"$LOG_FILE"
        fi
    fi

    # Python setup.py with custom install commands
    if [[ "$PKG_MANAGER" == "pip" ]]; then
        local setup_hits
        setup_hits="$(grep -rEIl "${NOISE_EXCLUDES[@]}" 'class[[:space:]]+\w+\(.*install.*\)' "$SANDBOX_DIR" --include="setup.py" 2>/dev/null)"
        if [[ -n "$setup_hits" ]]; then
            issues_found=1
            fail "Custom install command override found in: $(echo "$setup_hits" | tr '\n' ' ')"
            echo "$setup_hits" >>"$LOG_FILE"
        fi
    fi

    # Webhook URLs (Discord/Telegram/Slack) — common exfiltration channel
    local webhook_hits
    webhook_hits="$(grep -rEIl "${NOISE_EXCLUDES[@]}" '(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services)' "$SANDBOX_DIR" 2>/dev/null)"
    if [[ -n "$webhook_hits" ]]; then
        issues_found=1
        fail "Chat webhook URLs found (possible exfiltration) in: $(echo "$webhook_hits" | tr '\n' ' ')"
        echo "$webhook_hits" >>"$LOG_FILE"
    fi

    # Environment variable harvesting — bulk-dumping env vars or reading
    # known secret-shaped names, not routine single-key lookups.
    local env_hits
    env_hits="$(grep -rEIl "${NOISE_EXCLUDES[@]}" '(Object\.keys\(process\.env\)|JSON\.stringify\(process\.env\)|\{\s*\.\.\.\s*process\.env\s*\}|os\.environ\.(items|copy)\(\)|dict\(os\.environ\)|os\.getenv\(["'\'']*(AWS_SECRET|AWS_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN|PRIVATE_KEY)["'\''])' "$SANDBOX_DIR" 2>/dev/null)"
    if [[ -n "$env_hits" ]]; then
        issues_found=1
        fail "Potential environment variable harvesting found in: $(echo "$env_hits" | tr '\n' ' ')"
        echo "$env_hits" >>"$LOG_FILE"
    fi

    if [[ "$issues_found" -eq 0 ]]; then
        log "INFO" "Static analysis found no issues."
        return 0
    fi
    return 1
}

# ---------------------------------------------------------------------------
# Step 5: GuardDog behavioral analysis (optional)
# ---------------------------------------------------------------------------

run_guarddog() {
    log "INFO" "--- Step 5: GuardDog behavioral analysis ---"
    if ! command -v guarddog >/dev/null 2>&1; then
        log "WARN" "guarddog not found; skipping (pip install guarddog to enable)."
        return 0
    fi

    local ecosystem
    [[ "$PKG_MANAGER" == "npm" ]] && ecosystem="npm" || ecosystem="pypi"

    local rc=0
    for pkg in "${PACKAGES[@]}"; do
        local out
        out="$(guarddog "$ecosystem" scan "$pkg" 2>&1)"
        echo "$out" >>"$LOG_FILE"
        if echo "$out" | grep -qiE 'suspicious|malicious|flagged'; then
            fail "GuardDog flagged package '${pkg}':\n${out}"
            rc=1
        fi
    done

    [[ $rc -eq 0 ]] && log "INFO" "GuardDog scan clean."
    return $rc
}

# ---------------------------------------------------------------------------
# Step 6: Supply-chain checks (Socket for npm, pip-audit for pip)
# ---------------------------------------------------------------------------

run_supply_chain_checks() {
    log "INFO" "--- Step 6: Supply-chain checks ---"

    if [[ "$PKG_MANAGER" == "npm" ]]; then
        if ! command -v socket >/dev/null 2>&1; then
            log "WARN" "socket CLI not found; skipping Socket supply-chain check (npm install -g @socketsecurity/cli to enable)."
            return 0
        fi
        local out rc
        out="$(cd "$SANDBOX_DIR" && socket npm audit --json 2>&1)"
        rc=$?
        echo "$out" >>"$LOG_FILE"
        if [[ $rc -ne 0 ]]; then
            fail "Socket flagged supply-chain issues:\n${out}"
            return 1
        fi
        log "INFO" "Socket supply-chain check clean."
    else
        if ! command -v pip-audit >/dev/null 2>&1; then
            log "WARN" "pip-audit not found; skipping (pip install pip-audit to enable)."
            return 0
        fi
        local out rc
        out="$(pip-audit --strict -r <(printf '%s\n' "${PACKAGES[@]}") 2>&1)"
        rc=$?
        echo "$out" >>"$LOG_FILE"
        if [[ $rc -ne 0 ]]; then
            fail "pip-audit flagged known vulnerabilities:\n${out}"
            return 1
        fi
        log "INFO" "pip-audit check clean."
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Step 7: Install to persistent lib dir (only if everything passed)
# ---------------------------------------------------------------------------

install_to_lib() {
    log "INFO" "--- Step 7: Installing to persistent lib directory ---"
    local dest="${LIB_DIR}/${TIMESTAMP}"
    mkdir -p "$dest"

    if [[ "$PKG_MANAGER" == "npm" ]]; then
        cp -a "$SANDBOX_DIR/node_modules" "$dest/" 2>/dev/null
        cp -a "$SANDBOX_DIR/package.json" "$SANDBOX_DIR/package-lock.json" "$dest/" 2>/dev/null
    else
        cp -a "$SANDBOX_DIR"/*.tar.gz "$SANDBOX_DIR"/*.whl "$dest/" 2>/dev/null
    fi

    log "INFO" "Installed to: ${dest}"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

main() {
    download_packages || true

    if [[ $FAILED -eq 0 ]]; then
        run_clamav_scan
        sweep_base64
        static_analysis
        run_guarddog
        run_supply_chain_checks
    fi

    echo "" | tee -a "$LOG_FILE"
    if [[ $FAILED -eq 0 ]]; then
        log "INFO" "=== All checks passed ==="
        install_to_lib
        log "INFO" "Cleaning up sandbox: ${SANDBOX_ROOT}"
        rm -rf "$SANDBOX_ROOT"
        log "INFO" "=== safe-package-install run finished: SUCCESS ==="
        exit 0
    else
        log "ERROR" "=== One or more checks FAILED ==="
        for reason in "${FAIL_REASONS[@]}"; do
            log "ERROR" "  - ${reason}"
        done
        log "ERROR" "Sandbox preserved for inspection at: ${SANDBOX_ROOT}"
        log "ERROR" "=== safe-package-install run finished: FAILURE ==="
        exit 1
    fi
}

main
