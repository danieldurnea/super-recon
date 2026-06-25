#!/usr/bin/env bash
# =============================================================================
# SUPER RECON v4.0 - Generic + Powerful Edition
# Subdomain discovery, live probing, URL crawling, JS analysis, API fuzzing,
# auth testing and (optional) nuclei scanning in one modular bash pipeline.
#
# Usage: ./super_recon.sh -d example.com [--deep] [--aggressive] [-w wordlist]
#        ./super_recon.sh -l domains.txt --deep
# =============================================================================

set -uo pipefail

# --- Configuration ------------------------------------------------------------
THREADS=50
RATE_LIMIT=150                          # max requests/sec for nuclei (-rl)
RESOLVERS="${RESOLVERS:-$HOME/tools/resolvers.txt}"   # optional, used if present
OUTPUT_BASE="super_recon"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
DEEP_MODE=false
AGGRESSIVE_MODE=false
WORDLIST=''                             # custom API wordlist (optional)
DOMAIN_LIST=''                          # file with one domain per line (optional)
JS_DOWNLOAD_LIMIT=1000                  # max JS files to download
USER_AGENT="Mozilla/5.0 (compatible; SuperRecon/4.0; +https://github.com/NULL200OK/super_recon.sh)"
CURL_TIMEOUT=15
PROBE_TIMEOUT=7
SCREENSHOTS=false                       # gowitness screenshots of alive hosts
PORTSCAN=false                          # naabu port scan
NAABU_TOP_PORTS=100                     # naabu --top-ports
SLACK_WEBHOOK_URL="${SLACK_WEBHOOK_URL:-}"     # optional, summary notification
DISCORD_WEBHOOK_URL="${DISCORD_WEBHOOK_URL:-}" # optional, summary notification

# --- Colors (auto-disabled when not a TTY or NO_COLOR/NOCOLOR is set) ---------
if [[ -n "${NO_COLOR:-}${NOCOLOR:-}" || ! -t 1 ]]; then
    RED='' GREEN='' YELLOW='' BLUE='' MAGENTA='' CYAN='' NC=''
else
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
    BLUE='\033[0;34m'; MAGENTA='\033[0;35m'; CYAN='\033[0;36m'; NC='\033[0m'
fi

info() { echo -e "${BLUE}[*]${NC} $*"; }
ok()   { echo -e "    ${GREEN}✓${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*" >&2; }
err()  { echo -e "${RED}[!]${NC} $*" >&2; }

# Tool availability flags (populated by check_deps)
CHAOS_AVAILABLE=false
FFUF_AVAILABLE=false
NUCLEI_AVAILABLE=false
LINKFINDER_AVAILABLE=false
DNSX_AVAILABLE=false
GF_AVAILABLE=false
NAABU_AVAILABLE=false
GOWITNESS_AVAILABLE=false

# --- Usage --------------------------------------------------------------------
usage() {
    cat << EOF
${CYAN}Super Recon v4.0 - Powerful & Customisable${NC}

Usage: $0 (-d <domain> | -l <file>) [OPTIONS]

OPTIONS:
    -d, --domain        Target domain (e.g., example.com)
    -l, --list          File with one target domain per line
    --deep              Enable historical URL collection (Wayback + GAU)
    --aggressive        Enable ffuf API bruteforce, full auth matrix and nuclei
    --screenshots       Screenshot alive hosts with gowitness
    --ports             Port scan subdomains with naabu (top $NAABU_TOP_PORTS)
    -w, --wordlist      Custom API wordlist file (built-in list used if not set)
    -o, --output        Output base directory (default: super_recon_TIMESTAMP)
    -t, --threads       Concurrency for httpx/katana/ffuf/probing (default: $THREADS)
    -h, --help          Show this help

ENV (optional):
    SLACK_WEBHOOK_URL / DISCORD_WEBHOOK_URL   Post a summary when each scan ends
    RESOLVERS                                 Resolver list for subfinder/dnsx

REQUIRED TOOLS:
    subfinder, assetfinder, jq, anew, httpx, katana, curl
    Optional --deep:        waybackurls, gau
    Optional resolving:     dnsx, chaos
    Optional JS analysis:   linkfinder
    Optional --aggressive:  ffuf, nuclei
    Optional --screenshots: gowitness
    Optional --ports:       naabu
    Optional categorising:  gf

EXAMPLES:
    $0 -d example.com                              # Fast recon
    $0 -d example.com --deep                       # With historical URLs
    $0 -d example.com --deep --aggressive -w api.txt -t 80
    $0 -l scope.txt --deep                         # Multiple domains
EOF
    exit 0
}

# --- Dependency Check (non-fatal warnings) ------------------------------------
check_deps() {
    local missing=()
    local required=("subfinder" "assetfinder" "jq" "anew" "httpx" "katana" "curl")

    [[ "$DEEP_MODE" == true ]] && required+=("waybackurls" "gau")
    [[ "$AGGRESSIVE_MODE" == true ]] && required+=("ffuf")

    local tool
    for tool in "${required[@]}"; do
        command -v "$tool" &> /dev/null || missing+=("$tool")
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        warn "Missing tools: ${missing[*]} — some features may be limited"
        warn "Install with: sudo apt install <tool>  or  go install ..."
    fi

    command -v chaos      &> /dev/null && CHAOS_AVAILABLE=true
    command -v ffuf       &> /dev/null && FFUF_AVAILABLE=true
    command -v nuclei     &> /dev/null && NUCLEI_AVAILABLE=true
    command -v linkfinder &> /dev/null && LINKFINDER_AVAILABLE=true
    command -v dnsx       &> /dev/null && DNSX_AVAILABLE=true
    command -v gf         &> /dev/null && GF_AVAILABLE=true
    command -v naabu      &> /dev/null && NAABU_AVAILABLE=true
    command -v gowitness  &> /dev/null && GOWITNESS_AVAILABLE=true

    [[ "$SCREENSHOTS" == true && "$GOWITNESS_AVAILABLE" == false ]] && warn "--screenshots set but gowitness not found; skipping"
    [[ "$PORTSCAN" == true && "$NAABU_AVAILABLE" == false ]] && warn "--ports set but naabu not found; skipping"
}

# --- Notify (Slack / Discord webhooks; both optional) -------------------------
notify() {
    local domain="$1" outdir="$2" subs="$3" alive="$4" urls="$5" api="$6" secrets="$7" nuclei="$8"
    [[ -z "${SLACK_WEBHOOK_URL}${DISCORD_WEBHOOK_URL}" ]] && return 0
    local text="Super Recon done — ${domain}
Subs: ${subs} | Alive: ${alive} | URLs: ${urls} | API: ${api} | Secrets: ${secrets} | Nuclei: ${nuclei}
Output: ${outdir}"
    if [[ -n "$SLACK_WEBHOOK_URL" ]]; then
        curl -s -m 15 -X POST -H 'Content-type: application/json' \
            --data "$(jq -n --arg t "$text" '{text:$t}')" "$SLACK_WEBHOOK_URL" >/dev/null 2>&1 || true
    fi
    if [[ -n "$DISCORD_WEBHOOK_URL" ]]; then
        curl -s -m 15 -H 'Content-type: application/json' \
            --data "$(jq -n --arg t "$text" '{content:$t}')" "$DISCORD_WEBHOOK_URL" >/dev/null 2>&1 || true
    fi
}

# --- Helper: probe one URL, print "url -> code" if interesting ----------------
# Exported so it can be driven by xargs -P for parallel probing.
probe_url() {
    local url="$1" code
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time "${PROBE_TIMEOUT:-7}" \
        -A "${USER_AGENT:-SuperRecon}" "$url" 2>/dev/null || echo "000")
    [[ "$code" != "404" && "$code" != "000" ]] && printf '%s -> %s\n' "$url" "$code"
    return 0
}
export -f probe_url

# --- Process Single Domain ----------------------------------------------------
process_domain() {
    local domain="$1"
    local outdir="$OUTPUT_BASE/$domain"
    mkdir -p "$outdir" "$outdir/js_downloads" "$outdir/api_tests" "$outdir/reports"

    # Escaped domain for scope-filtering regex
    local domain_re="${domain//./\\.}"

    echo -e "${GREEN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║          🎯 TARGET: $domain${NC}"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════════════╝${NC}"
    echo -e "${YELLOW}[*] Mode: DEEP=$DEEP_MODE | AGGRESSIVE=$AGGRESSIVE_MODE | THREADS=$THREADS${NC}"
    echo ""

    # =========================== PHASE 1: Subdomains ===========================
    info "[1/7] 🌐 Subdomain Enumeration (4+ sources)"
    local subfinder_args=(-d "$domain" -silent)
    [[ -f "$RESOLVERS" ]] && subfinder_args+=(-rL "$RESOLVERS")
    {
        subfinder "${subfinder_args[@]}" 2>/dev/null
        assetfinder --subs-only "$domain" 2>/dev/null
        curl -s --max-time 30 -A "$USER_AGENT" \
            "https://crt.sh/?q=%25.$domain&output=json" \
            | jq -r '.[].name_value' 2>/dev/null | sed 's/\*\.//g' | sort -u
        [[ "$CHAOS_AVAILABLE" == true ]] && chaos -d "$domain" -silent 2>/dev/null
    } | grep -E "^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$" \
      | grep -E "(^|\.)${domain_re}$" \
      | sort -u > "$outdir/subs.txt" 2>/dev/null || true

    # Optional: keep only resolvable hosts (faster httpx phase)
    if [[ "$DNSX_AVAILABLE" == true && -s "$outdir/subs.txt" ]]; then
        local dnsx_args=(-silent)
        [[ -f "$RESOLVERS" ]] && dnsx_args+=(-r "$RESOLVERS")
        dnsx "${dnsx_args[@]}" < "$outdir/subs.txt" 2>/dev/null \
            | sort -u > "$outdir/subs_resolved.txt" || true
        [[ -s "$outdir/subs_resolved.txt" ]] && cp "$outdir/subs_resolved.txt" "$outdir/subs.txt"
    fi

    local sub_count; sub_count=$(wc -l < "$outdir/subs.txt" 2>/dev/null | tr -d ' ' || echo 0)
    ok "$sub_count unique in-scope subdomains"

    # =========================== PHASE 2: Alive Hosts ==========================
    info "[2/7] 🏓 Probing Alive Hosts (httpx)"
    : > "$outdir/alive.txt"
    if [[ -s "$outdir/subs.txt" ]]; then
        httpx -silent -threads "$THREADS" -status-code -title -tech-detect \
            -follow-redirects -no-color -o "$outdir/alive_full.txt" \
            < "$outdir/subs.txt" 2>/dev/null || true
        grep -E '\[(200|201|204|301|302|307|308|401|403|405|500)\]' \
            "$outdir/alive_full.txt" 2>/dev/null | awk '{print $1}' \
            | sort -u > "$outdir/alive.txt" || true
    fi
    local alive_count; alive_count=$(wc -l < "$outdir/alive.txt" 2>/dev/null | tr -d ' ' || echo 0)
    ok "$alive_count alive hosts"

    # --- Optional: port scan (naabu) ---
    if [[ "$PORTSCAN" == true && "$NAABU_AVAILABLE" == true && -s "$outdir/subs.txt" ]]; then
        echo "    → Port scanning with naabu (top $NAABU_TOP_PORTS)..."
        naabu -list "$outdir/subs.txt" -top-ports "$NAABU_TOP_PORTS" -silent \
            -o "$outdir/ports.txt" 2>/dev/null || true
        local port_count; port_count=$(wc -l < "$outdir/ports.txt" 2>/dev/null | tr -d ' ' || echo 0)
        ok "$port_count open host:port pairs (ports.txt)"
    fi

    # --- Optional: screenshots (gowitness) ---
    if [[ "$SCREENSHOTS" == true && "$GOWITNESS_AVAILABLE" == true && -s "$outdir/alive.txt" ]]; then
        echo "    → Screenshotting alive hosts (gowitness)..."
        mkdir -p "$outdir/screenshots"
        # gowitness v3 syntax first, fall back to v2
        gowitness scan file -f "$outdir/alive.txt" --screenshot-path "$outdir/screenshots" 2>/dev/null \
            || gowitness file -f "$outdir/alive.txt" -P "$outdir/screenshots" 2>/dev/null || true
        local shot_count; shot_count=$(find "$outdir/screenshots" -type f 2>/dev/null | wc -l | tr -d ' ')
        ok "$shot_count screenshots saved (screenshots/)"
    fi

    # =========================== PHASE 3: URL Collection =======================
    info "[3/7] 🔗 URL & Endpoint Discovery"
    : > "$outdir/urls_raw.txt"

    if [[ -s "$outdir/alive.txt" ]]; then
        echo "    → Crawling with Katana (depth=3)..."
        katana -silent -d 3 -jc -kf all -c "$THREADS" < "$outdir/alive.txt" \
            2>/dev/null | anew "$outdir/urls_raw.txt" > /dev/null || true
    fi

    if [[ "$DEEP_MODE" == true && -s "$outdir/alive.txt" ]]; then
        echo "    → Fetching historical URLs (Wayback + GAU)..."
        waybackurls < "$outdir/alive.txt" 2>/dev/null \
            | anew "$outdir/urls_raw.txt" > /dev/null || true
        gau --subs --threads "$THREADS" < "$outdir/alive.txt" 2>/dev/null \
            | anew "$outdir/urls_raw.txt" > /dev/null || true
    fi

    sort -u "$outdir/urls_raw.txt" > "$outdir/urls.txt" 2>/dev/null || true
    local url_count; url_count=$(wc -l < "$outdir/urls.txt" 2>/dev/null | tr -d ' ' || echo 0)
    ok "$url_count total URLs"

    # =========================== PHASE 4: Live JS Extraction ===================
    info "[4/7] 📜 JavaScript Extraction (Live + Historical)"

    grep -E "\.js(\?|$)" "$outdir/urls.txt" 2>/dev/null | sort -u \
        > "$outdir/js_urls_from_urls.txt" || true

    echo "    → Extracting JS from live pages (script tags)..."
    : > "$outdir/js_from_live.txt"
    if [[ -s "$outdir/alive.txt" ]]; then
        while IFS= read -r host; do
            [[ -z "$host" ]] && continue
            curl -s -L --max-time 10 -A "$USER_AGENT" "$host" 2>/dev/null \
                | grep -oE "src=[\"'][^\"']*\.js[^\"']*[\"']" \
                | sed -E "s/^src=[\"']//; s/[\"']$//" \
                | while IFS= read -r js_path; do
                    case "$js_path" in
                        http*) echo "$js_path" ;;
                        //*)   echo "https:$js_path" ;;
                        /*)    echo "${host}${js_path}" ;;
                        *)     echo "${host}/${js_path}" ;;
                    esac
                done
        done < "$outdir/alive.txt"
    fi | sort -u > "$outdir/js_from_live.txt"

    cat "$outdir/js_urls_from_urls.txt" "$outdir/js_from_live.txt" 2>/dev/null \
        | sort -u > "$outdir/js_all.txt"
    local js_count; js_count=$(wc -l < "$outdir/js_all.txt" 2>/dev/null | tr -d ' ' || echo 0)
    ok "$js_count unique JavaScript files"

    # =========================== PHASE 5: JS Download + Analysis ===============
    info "[5/7] 🔍 JavaScript Deep Analysis (Download + LinkFinder + Secrets)"
    : > "$outdir/js_endpoints.txt"
    : > "$outdir/js_secrets.txt"

    if [[ -s "$outdir/js_all.txt" ]]; then
        # Parallel download (md5-named to avoid collisions/overwrites)
        head -n "$JS_DOWNLOAD_LIMIT" "$outdir/js_all.txt" \
            | xargs -P "$THREADS" -I{} bash -c '
                url="$1"; dir="$2"; ua="$3"; to="$4"
                [[ -z "$url" ]] && exit 0
                fname=$(printf "%s" "$url" | md5sum | cut -d" " -f1)
                curl -s -L --max-time "$to" -A "$ua" "$url" -o "$dir/$fname.js" 2>/dev/null || true
            ' _ {} "$outdir/js_downloads" "$USER_AGENT" "$CURL_TIMEOUT" 2>/dev/null || true

        # Analyse each downloaded file
        local f
        for f in "$outdir/js_downloads"/*.js; do
            [[ -f "$f" ]] || continue
            if [[ "$LINKFINDER_AVAILABLE" == true ]]; then
                linkfinder -i "$f" -o cli 2>/dev/null | anew "$outdir/js_endpoints.txt" > /dev/null || true
            else
                # PCRE (-oP) so non-capturing groups actually work
                grep -oP '"(?:https?://[^"]*|/[^"]*(?:/api/|/v[0-9]/|/auth/|/security/|/pin/|/verify/|/refresh/|/csrf/|/login/|/register/|/user/|/order/|/product/|/search/|/payment/|/checkout/|/admin/|/dashboard/|/panel|/graphql)[^"]*)"' \
                    "$f" 2>/dev/null | tr -d '"' | anew "$outdir/js_endpoints.txt" > /dev/null || true
            fi
            grep -iE '(api_key|apikey|secret|token|password|auth|jwt|bearer|aws_access|aws_secret|private_key|client_secret)' \
                "$f" 2>/dev/null | anew "$outdir/js_secrets.txt" > /dev/null || true
        done
    fi

    local js_downloaded; js_downloaded=$(find "$outdir/js_downloads" -maxdepth 1 -name '*.js' 2>/dev/null | wc -l | tr -d ' ')
    local ep_count;     ep_count=$(wc -l < "$outdir/js_endpoints.txt" 2>/dev/null | tr -d ' ' || echo 0)
    local secret_hints; secret_hints=$(wc -l < "$outdir/js_secrets.txt" 2>/dev/null | tr -d ' ' || echo 0)
    ok "Downloaded $js_downloaded JS files"
    ok "Extracted $ep_count potential endpoints from JS"
    ok "Found $secret_hints lines with potential secrets (check js_secrets.txt)"

    # =========================== PHASE 6: API Discovery ========================
    info "[6/7] 🎯 API Endpoint Discovery (Bruteforce + Auth Testing)"
    : > "$outdir/api_endpoints.txt"
    : > "$outdir/api_auth_matrix.txt"

    # Resolve API wordlist
    if [[ -n "$WORDLIST" && -f "$WORDLIST" ]]; then
        cp "$WORDLIST" "$outdir/api_wordlist.txt"
        echo "    → Using custom wordlist: $WORDLIST"
    else
        [[ -n "$WORDLIST" ]] && warn "Custom wordlist not found, using built-in"
        write_builtin_wordlist "$outdir/api_wordlist.txt"
    fi

    if [[ -s "$outdir/alive.txt" && "$AGGRESSIVE_MODE" == true ]]; then
        if [[ "$FFUF_AVAILABLE" == true ]]; then
            echo "    → ffuf bruteforce on all alive hosts..."
            while IFS= read -r host; do
                [[ -z "$host" ]] && continue
                ffuf -w "$outdir/api_wordlist.txt:FUZZ" -u "${host}FUZZ" \
                    -mc 200,201,202,204,301,302,307,308,401,403,405,500 \
                    -ac -t "$THREADS" -timeout "$PROBE_TIMEOUT" -H "User-Agent: $USER_AGENT" \
                    -of json -o "$outdir/api_tests/ffuf_$(printf '%s' "$host" | md5sum | cut -d' ' -f1).json" \
                    -s 2>/dev/null || true
            done < "$outdir/alive.txt"
            # Merge ffuf results
            if compgen -G "$outdir/api_tests/ffuf_*.json" > /dev/null 2>&1; then
                jq -r '.results[]? | "\(.url) -> \(.status)"' "$outdir"/api_tests/ffuf_*.json 2>/dev/null \
                    | sort -u > "$outdir/api_endpoints.txt" || true
            fi
        else
            echo "    → ffuf not found; parallel curl bruteforce..."
            while IFS= read -r host; do
                [[ -z "$host" ]] && continue
                while IFS= read -r path; do
                    [[ -z "$path" ]] && echo "" || echo "${host}${path}"
                done < "$outdir/api_wordlist.txt"
            done < "$outdir/alive.txt" \
                | xargs -P "$THREADS" -I{} bash -c 'probe_url "$1"' _ {} \
                | sort -u > "$outdir/api_endpoints.txt" || true
        fi

        # Auth matrix only on confirmed endpoints (NoAuth/Bearer/Cookie)
        echo "    → Building auth matrix on discovered endpoints..."
        cut -d' ' -f1 "$outdir/api_endpoints.txt" | sort -u | while IFS= read -r url; do
            [[ -z "$url" ]] && continue
            local na be co
            na=$(curl -s -o /dev/null -w '%{http_code}' --max-time "$PROBE_TIMEOUT" -A "$USER_AGENT" "$url" 2>/dev/null || echo 000)
            be=$(curl -s -o /dev/null -w '%{http_code}' --max-time "$PROBE_TIMEOUT" -A "$USER_AGENT" -H "Authorization: Bearer fake" "$url" 2>/dev/null || echo 000)
            co=$(curl -s -o /dev/null -w '%{http_code}' --max-time "$PROBE_TIMEOUT" -A "$USER_AGENT" -b "session=fake" "$url" 2>/dev/null || echo 000)
            echo "$url | NoAuth:$na | Bearer:$be | Cookie:$co" >> "$outdir/api_auth_matrix.txt"
        done
    elif [[ -s "$outdir/alive.txt" ]]; then
        echo "    → Light API check (top 10 paths) — use --aggressive for full"
        head -n 10 "$outdir/api_wordlist.txt" | while IFS= read -r path; do
            [[ -z "$path" ]] && continue
            while IFS= read -r host; do echo "${host}${path}"; done < "$outdir/alive.txt"
        done | xargs -P "$THREADS" -I{} bash -c 'probe_url "$1"' _ {} \
            | sort -u > "$outdir/api_endpoints.txt" || true
    fi

    local api_count; api_count=$(wc -l < "$outdir/api_endpoints.txt" 2>/dev/null | tr -d ' ' || echo 0)
    ok "Found $api_count API endpoints"

    # =========================== PHASE 7: Categorise + Scan ====================
    info "[7/7] 📂 Categorisation, nuclei & Reporting"

    grep -E "api|\.json|\.xml|graphql|\.env|\.config|\.bak|\.sql|\.yaml|\.yml" "$outdir/urls.txt" 2>/dev/null \
        | sort -u > "$outdir/interesting.txt" || true
    grep -E "admin|dashboard|manage|control|system|config|setup|install" "$outdir/urls.txt" 2>/dev/null \
        | sort -u > "$outdir/admin_panels.txt" || true
    grep -E "upload|file|download|image|media|asset" "$outdir/urls.txt" 2>/dev/null \
        | sort -u > "$outdir/upload_endpoints.txt" || true

    # gf patterns (if installed) for higher-signal categorisation
    if [[ "$GF_AVAILABLE" == true && -s "$outdir/urls.txt" ]]; then
        local pat
        for pat in xss sqli ssrf redirect lfi idor; do
            gf "$pat" < "$outdir/urls.txt" 2>/dev/null | sort -u > "$outdir/gf_${pat}.txt" || true
        done
    fi

    grep -iE "secret|key|token|password|api_key|auth|bearer|jwt" "$outdir/js_endpoints.txt" 2>/dev/null \
        > "$outdir/sensitive_js_hints.txt" || true
    cat "$outdir/js_secrets.txt" >> "$outdir/sensitive_js_hints.txt" 2>/dev/null || true
    sort -u "$outdir/sensitive_js_hints.txt" -o "$outdir/sensitive_js_hints.txt" 2>/dev/null || true

    # nuclei in aggressive mode (if available)
    local nuclei_findings=0
    if [[ "$AGGRESSIVE_MODE" == true && "$NUCLEI_AVAILABLE" == true && -s "$outdir/alive.txt" ]]; then
        echo "    → Running nuclei (low,medium,high,critical)..."
        nuclei -l "$outdir/alive.txt" -severity low,medium,high,critical \
            -rl "$RATE_LIMIT" -silent -o "$outdir/nuclei_results.txt" 2>/dev/null || true
        nuclei_findings=$(wc -l < "$outdir/nuclei_results.txt" 2>/dev/null | tr -d ' ' || echo 0)
        ok "nuclei findings: $nuclei_findings"
    fi

    write_report "$domain" "$outdir" \
        "$sub_count" "$alive_count" "$url_count" "$js_count" \
        "$ep_count" "$secret_hints" "$api_count" "$nuclei_findings"

    print_summary "$domain" "$outdir" \
        "$sub_count" "$alive_count" "$url_count" "$js_count" \
        "$ep_count" "$secret_hints" "$api_count" "$nuclei_findings"

    notify "$domain" "$outdir" "$sub_count" "$alive_count" "$url_count" \
        "$api_count" "$secret_hints" "$nuclei_findings"
}

# --- Built-in API wordlist ----------------------------------------------------
write_builtin_wordlist() {
    cat > "$1" << 'EOF'
/api
/api/v1
/api/v2
/api/v3
/api/auth
/api/login
/api/logout
/api/register
/api/user
/api/users
/api/profile
/api/account
/api/settings
/api/password/reset
/api/token
/api/refresh
/api/oauth
/api/oidc
/api/sso
/api/graphql
/api/rest
/api/json
/api/health
/api/status
/api/version
/api/metrics
/api/docs
/api/swagger
/api/openapi
/api/swagger.json
/api/v1/swagger.json
/swagger
/swagger-ui
/swagger/index.html
/docs
/redoc
/api-docs
/actuator
/actuator/health
/actuator/info
/actuator/metrics
/actuator/env
/actuator/mappings
/actuator/loggers
/actuator/heapdump
/.env
/.git/config
/debug/vars
/debug/pprof
/api/admin
/api/management
/api/backup
/api/export
/api/import
/api/upload
/api/files
/api/search
/api/reports
/api/webhooks
/api/integrations
/api/config
/api/debug
/api/security
/api/ping
/admin
/admin/login
/admin/dashboard
/admin/users
/admin/settings
/dashboard
/console
/manager
/status
/server-status
/server-info
/phpinfo.php
/info.php
/test.php
/robots.txt
/sitemap.xml
/crossdomain.xml
/clientaccesspolicy.xml
/web.config
/.well-known/security.txt
/.well-known/openid-configuration
/.well-known/oauth-authorization-server
EOF
}

# --- Markdown report ----------------------------------------------------------
write_report() {
    local domain="$1" outdir="$2"
    local subs="$3" alive="$4" urls="$5" js="$6" eps="$7" secrets="$8" api="$9" nuclei="${10}"
    cat > "$outdir/reports/report.md" << EOF
# Super Recon Report — $domain

- **Generated:** $(date)
- **Mode:** DEEP=$DEEP_MODE, AGGRESSIVE=$AGGRESSIVE_MODE
- **API Wordlist:** $([[ -n "$WORDLIST" && -f "$WORDLIST" ]] && echo "Custom ($WORDLIST)" || echo "Built-in")

## Summary

| Metric | Count |
|---|---|
| Subdomains | $subs |
| Alive hosts | $alive |
| URLs | $urls |
| JS files | $js |
| JS endpoints | $eps |
| JS secret hints | $secrets |
| API endpoints | $api |
| Nuclei findings | $nuclei |

## Priority checklist

1. Check \`admin_panels.txt\` for unprotected admin interfaces
2. Review \`api_auth_matrix.txt\` for endpoints returning \`NoAuth:200\`
3. Examine \`js_secrets.txt\` / \`sensitive_js_hints.txt\` for hardcoded keys/tokens
4. Test \`upload_endpoints.txt\` for unrestricted file upload
5. Look for exposed config/env files in \`interesting.txt\`
6. Triage \`nuclei_results.txt\` (if present)
7. Run \`trufflehog filesystem --directory=$outdir/js_downloads\` for deep secret scan

_Output directory: $outdir/_
EOF
    ok "Report saved: $outdir/reports/report.md"
}

# --- Console summary ----------------------------------------------------------
print_summary() {
    local domain="$1" outdir="$2"
    local subs="$3" alive="$4" urls="$5" js="$6" eps="$7" secrets="$8" api="$9" nuclei="${10}"
    echo ""
    echo -e "${GREEN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║                    ✅ RECON COMPLETE                         ║${NC}"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════════════╝${NC}"
    echo -e "${CYAN}Statistics for $domain:${NC}"
    echo -e "  📡 Subdomains:      $subs"
    echo -e "  🟢 Alive hosts:     $alive"
    echo -e "  🔗 Total URLs:      $urls"
    echo -e "  📜 JS files:        $js"
    echo -e "  🔍 JS endpoints:    $eps"
    echo -e "  🔑 JS secret hints: $secrets"
    echo -e "  🎯 API endpoints:   $api"
    echo -e "  💥 Nuclei findings: $nuclei"
    echo ""
    echo -e "${YELLOW}📁 Output directory: $outdir/${NC}"
    echo -e "${CYAN}🚀 Suggested next steps:${NC}"
    echo -e "  ${MAGENTA}trufflehog filesystem --directory=$outdir/js_downloads --json > $outdir/trufflehog.json${NC}"
    echo -e "  ${MAGENTA}cat $outdir/js_all.txt | subjs | httpx -silent -o $outdir/live_js_endpoints.txt${NC}"
    echo ""
}

# =========================== MAIN ============================================
main() {
    local domain=''

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -d|--domain)    domain="$2"; shift 2 ;;
            -l|--list)      DOMAIN_LIST="$2"; shift 2 ;;
            --deep)         DEEP_MODE=true; shift ;;
            --aggressive)   AGGRESSIVE_MODE=true; shift ;;
            --screenshots)  SCREENSHOTS=true; shift ;;
            --ports)        PORTSCAN=true; shift ;;
            -w|--wordlist)  WORDLIST="$2"; shift 2 ;;
            -o|--output)    OUTPUT_BASE="$2"; shift 2 ;;
            -t|--threads)   THREADS="$2"; shift 2 ;;
            -h|--help)      usage ;;
            *)              err "Unknown option: $1"; usage ;;
        esac
    done

    if [[ -z "$domain" && -z "$DOMAIN_LIST" ]]; then
        err "No target domain provided (use -d or -l)"
        usage
    fi

    OUTPUT_BASE="${OUTPUT_BASE}_${TIMESTAMP}"
    mkdir -p "$OUTPUT_BASE"
    check_deps

    if [[ -n "$DOMAIN_LIST" ]]; then
        [[ -f "$DOMAIN_LIST" ]] || { err "Domain list not found: $DOMAIN_LIST"; exit 1; }
        while IFS= read -r d; do
            d="$(echo "$d" | tr -d '[:space:]')"
            [[ -z "$d" || "$d" == \#* ]] && continue
            process_domain "$d"
        done < "$DOMAIN_LIST"
    else
        process_domain "$domain"
    fi

    echo -e "${GREEN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║  🏁 All scans finished. Happy (authorised) bug hunting! 🐞   ║${NC}"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════════════╝${NC}"
}

# Only auto-run when executed directly (allows `source`-ing for unit tests)
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
