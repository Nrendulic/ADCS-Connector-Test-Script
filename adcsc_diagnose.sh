#!/bin/bash
# ==========================================================================
# adcsc_diagnose.sh: diagnose a Jamf AD CS Connector directly, without Jamf Pro.
#
#
# PURPOSE
#   When certificate issuance through the AD CS Connector fails, Jamf Pro's
#   error is usually too generic to act on. This script talks to the
#   Connector itself, one layer at a time, shows the raw data at each layer,
#   and flags exactly what breaks:
#
#     1  Local inputs   the server cert and client identity from the installer
#     2  DNS            does the Connector name resolve
#     3  TCP            is the port reachable
#     4  TLS            protocol, cipher, cert chain, SNI, client-cert request
#     5  Trust          does the live cert match / chain to adcs-proxy-ca.cer,
#                       does the host name match it
#     6  Client auth    does IIS demand a client cert, does it accept ours
#                       (harmless GET probes, nothing is sent to the CA)
#     7  Connector/CA   submit a CSR, decode the CA's answer and error codes
#     8  Retrieval      fetch the issued cert by request ID
#     9  Issued cert    subject, EKU, template, CRL/AIA, key match, chain
#
#   It keeps going after a failure whenever later checks still tell you
#   something (e.g. strict TLS fails -> retries with --insecure so the
#   client-auth and CA layers can still be examined), then prints a summary
#   naming the FIRST layer that failed.
#
# OUTPUT
#   Everything printed is also written to a log in the work folder, along
#   with every raw artifact (curl -v traces, headers, bodies, s_client
#   output, CSR, issued cert). No password is ever printed or logged, so the
#   log can go to whoever is helping you. It does contain public certs.
#
# REQUIREMENTS
#   bash 3.2+ (macOS default is fine), openssl or LibreSSL, curl.
#   JSON: jq if present, else osascript (JXA, macOS), else python3.
#
# USAGE
#   Put adcs-proxy-ca.cer and client-cert.pfx next to this script (or set
#   certSubFolder), edit SETTINGS, then:
#     ADCSC_CLIENT_PFX_PASSWORD='...' ./adcsc_diagnose.sh
#   Without the variable you are prompted (input hidden).
#   Exit code: 0 = all passed, 2 = warnings only, 1 = at least one failure.
#
# [!] LAB / TROUBLESHOOTING USE. You are handling the Connector's client
#     identity outside Jamf Pro. Against a production CA, consider
#     re-running the Connector installer afterwards to get a fresh client
#     identity and uploading that to Jamf Pro.
# ==========================================================================

# This is a bash script. "sh adcsc_diagnose.sh" ignores the #!/bin/bash line:
# on macOS sh is bash 3.2 in POSIX mode (no process substitution before
# bash 5.1), on Linux it is usually dash. Restart under full bash if needed.
# (POSIX-only syntax until the "exec" below.)
case "${BASH_VERSION:-}:${SHELLOPTS:-}" in
  :*|*posix*)
    if [ -n "${ADCSC_REEXEC:-}" ] || ! command -v bash >/dev/null 2>&1; then
      echo "This script needs bash (not sh or bash in POSIX mode). Run: bash \"$0\"" >&2
      exit 1
    fi
    unset POSIXLY_CORRECT
    ADCSC_REEXEC=1 exec bash "$0" "$@"
    ;;
esac

set -u
set -o pipefail

# ==========================================================================
# SETTINGS
# ==========================================================================

# FQDN of the CA server. Sent as "dc" in the Connector API (it is the CA
# host, not a domain controller). No scheme/port.
adcsCaHostname="adcs.my.org"

# CA instance name, as shown in certsrv under "Certification Authority (Local)".
adcsCaInstanceName="My Issuing CA"

# Enterprise CA: the template *name* (not the display name).
# Standalone CA: leave empty.
adcsCaTemplate="JamfADCSConnector"

# "fqdn" or "fqdn:port" of the Connector (IIS). No https://, no trailing /.
# Use the same name Jamf Pro is configured with.
connectorHostPort="adcs-connector.my.org"

# Folder with the installer outputs, relative to this script ("" = here).
certSubFolder=""
serverCertFileName="adcs-proxy-ca.cer"
clientCertFileName="client-cert.pfx"

# Optional: your issuing CA cert (and root), PEM or DER, to verify the
# issued certificate's chain. Relative to this script, or absolute.
issuingCaCertFile=""

# Subject CN for the test certificate. Plain string, no "/CN=".
subject="mycomputername-or-myusername"

# Passwords are read from environment variables of these names, if set in
# the shell that starts the script; ":-" means "empty if not set".
#   ADCSC_CLIENT_PFX_PASSWORD: password of client-cert.pfx (printed by the
#     Connector installer). If empty, you are prompted (input hidden).
#   ADCSC_NEW_P12_PASSWORD: password for the test .p12 this script creates.
#     If empty, a random one is generated and printed.
# You may type a value between the quotes instead, but the password then
# sits in this file in plain text.
clientPfxPassword="${ADCSC_CLIENT_PFX_PASSWORD:-}"
newP12Password="${ADCSC_NEW_P12_PASSWORD:-}"

# Which layers to run.
runClientAuthProbes=true   # GET probes with/without client cert (no CA traffic)
submitCsr=true             # false = stop before anything reaches the CA
retrieveOnlyRequestId=""   # e.g. "95": skip the CSR, only retrieve this request
                           # (use after approving a pending request in certsrv)
createP12=true             # bundle the issued cert + test key into a .p12

# If the request is pending CA manager approval, retry retrieval
# this many times, this many seconds apart.
pendingRetries=0
pendingWaitSeconds=15

# OpenSSL 3 cannot read older RC2-encrypted PFX files without -legacy, and a
# curl built on OpenSSL 3 cannot load them at all. true = make a re-encrypted
# working copy (in the work folder, owner-only) so the test can continue.
autoConvertLegacyPfx=true

# Warn when a certificate expires within this many days.
expiryWarnDays=30

# true  = show full raw output (curl -v traces, s_client, cert dumps).
# false = show only the key lines. Raw files are kept in the work folder either way.
showRawOutput=true

# Open the work folder when done (macOS Finder / xdg-open), only on a terminal.
openOutputFolder=true

# ==========================================================================
# END OF SETTINGS
# ==========================================================================

umask 077

# --------------------------------------------------------------------------
# Output and result tracking
# --------------------------------------------------------------------------
results=()
passCount=0; warnCount=0; failCount=0; skipCount=0
firstFail=""

hr()      { echo '=========================================================================='; }
section() { echo; hr; echo "== $*"; hr; }
sub()     { echo; echo "  -- $* --"; }
info()    { echo "  [info] $*"; }
raw()     { sed 's/^/     | /'; }
rawFile() { [[ -s "$1" ]] && raw < "$1" || echo "     | <empty>"; }

record() {  # record STATUS AREA MESSAGE
  local st=$1 area=$2 msg=$3
  results+=("${st}|${area}|${msg}")
  case $st in
    PASS) passCount=$((passCount + 1)) ;;
    WARN) warnCount=$((warnCount + 1)) ;;
    FAIL) failCount=$((failCount + 1)); [[ -z "$firstFail" ]] && firstFail="${area}: ${msg}" ;;
    SKIP) skipCount=$((skipCount + 1)) ;;
  esac
  printf '  [%s] %s: %s\n' "$st" "$area" "$msg"
}
pass() { record PASS "$@"; }
warn() { record WARN "$@"; }
fail() { record FAIL "$@"; }
skip() { record SKIP "$@"; }
hint() { echo "         -> $*"; }

isTrue() { [[ "$1" == true ]]; }

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
cfgEsc()     { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
jsonEscape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
pw()         { printf '%s\n' "$1"; }

jsonParser=""
if command -v jq >/dev/null 2>&1; then jsonParser=jq
elif [[ "$(uname)" == "Darwin" ]] && command -v osascript >/dev/null 2>&1; then jsonParser=osascript
elif command -v python3 >/dev/null 2>&1; then jsonParser=python3
fi

# jsonGet '<json>' key [key...]  -> value, or empty if missing/null/not JSON
jsonGet() {
  local json=$1; shift
  case $jsonParser in
    jq) printf '%s' "$json" | jq -r 'getpath($ARGS.positional) // empty' --args "$@" 2>/dev/null ;;
    osascript) osascript -l JavaScript -e 'function run(a){try{var d=JSON.parse(a[0])}catch(e){return ""}
        for(var i=1;i<a.length;i++){d=(d!==null&&typeof d==="object")?d[a[i]]:undefined}
        return (d===undefined||d===null)?"":String(d)}' "$json" "$@" 2>/dev/null ;;
    python3) python3 -c 'import sys,json
try: d=json.loads(sys.argv[1])
except Exception: sys.exit(0)
for k in sys.argv[2:]:
    d=d.get(k) if isinstance(d,dict) else None
if d is not None: sys.stdout.write(str(d))' "$json" "$@" 2>/dev/null ;;
  esac
}
isJson() {
  case $jsonParser in
    jq) printf '%s' "$1" | jq -e . >/dev/null 2>&1 ;;
    python3) python3 -c 'import sys,json; json.loads(sys.argv[1])' "$1" 2>/dev/null ;;
    osascript) [[ "$(osascript -l JavaScript -e 'function run(a){try{JSON.parse(a[0]);return "y"}catch(e){return "n"}}' "$1" 2>/dev/null)" == y ]] ;;
    *) [[ "$1" == \{* ]] ;;
  esac
}
jsonPretty() {
  case $jsonParser in
    jq) printf '%s' "$1" | jq . 2>/dev/null || printf '%s\n' "$1" ;;
    python3) printf '%s' "$1" | python3 -m json.tool 2>/dev/null || printf '%s\n' "$1" ;;
    *) printf '%s\n' "$1" ;;
  esac
}

# Certificate field helpers (work on a PEM file; OpenSSL 3 and LibreSSL)
certField() {  # certField file subject|issuer|serial|startdate|enddate
  openssl x509 -in "$1" -noout "-$2" 2>/dev/null | sed -E 's/^[A-Za-z]+= ?//'
}
certFp()   { openssl x509 -in "$1" -noout -fingerprint "-$2" 2>/dev/null | sed 's/^[^=]*=//'; }
certExt()  {  # certExt file "X509v3 Subject Alternative Name"  -> the line(s) after the header
  openssl x509 -in "$1" -noout -text 2>/dev/null | awk -v h="$2" 'index($0,h){f=1;next} f&&/^ {12}/{gsub(/^ +/,"");print;next} f{exit}'
}
certSummary() {  # certSummary file  -> prints key facts
  local f=$1
  info "Subject      : $(certField "$f" subject)"
  info "Issuer       : $(certField "$f" issuer)"
  info "Serial       : $(certField "$f" serial)"
  info "Valid        : $(certField "$f" startdate)  ->  $(certField "$f" enddate)"
  info "SAN          : $(certExt "$f" 'Subject Alternative Name' | tr '\n' ' ')"
  info "Key usage    : $(certExt "$f" 'X509v3 Key Usage' | tr '\n' ' ')"
  info "Ext key usage: $(certExt "$f" 'Extended Key Usage' | tr '\n' ' ')"
  info "Basic constr.: $(certExt "$f" 'Basic Constraints' | tr '\n' ' ')"
  info "SHA-1 thumb  : $(certFp "$f" sha1 | tr -d ':')  (as shown in the Windows cert store)"
  info "SHA-256      : $(certFp "$f" sha256)"
}
checkExpiry() {  # checkExpiry file area label
  if ! openssl x509 -in "$1" -noout -checkend 0 >/dev/null 2>&1; then
    fail "$2" "$3 has EXPIRED ($(certField "$1" enddate))."
  elif ! openssl x509 -in "$1" -noout -checkend $((expiryWarnDays * 86400)) >/dev/null 2>&1; then
    warn "$2" "$3 expires within ${expiryWarnDays} days ($(certField "$1" enddate))."
  else
    pass "$2" "$3 is within its validity period."
  fi
}
nameInCert() {  # nameInCert file host -> 0 if host is in SAN DNS names (or CN when no SAN)
  local f=$1 h names n
  h=$(printf '%s' "$2" | tr 'A-Z' 'a-z')
  names=$(certExt "$f" 'Subject Alternative Name' | tr ',' '\n' | sed -n 's/^ *DNS://p' | tr 'A-Z' 'a-z')
  if [[ -z "$names" ]]; then
    names=$(certField "$f" subject | tr ',/' '\n\n' | sed -n 's/^ *CN *= *//p' | tr 'A-Z' 'a-z')
  fi
  for n in $names; do
    [[ "$n" == "$h" ]] && return 0
    [[ "$n" == \*.* && "${h#*.}" == "${n#\*.}" ]] && return 0
  done
  return 1
}

# Windows / AD CS error codes seen in Connector messages.
decodeHresults() {  # decodeHresults "<text>"
  local codes c
  codes=$(printf '%s' "$1" | grep -oE '0x[89][0-9A-Fa-f]{7}' | tr 'A-F' 'a-f' | sort -u)
  for c in $codes; do
    case $c in
      0x80094011) hint "$c CERTSRV_E_ENROLL_DENIED: the CA's permissions do not let the Connector's account enroll."
                  hint "   certsrv > CA > Properties > Security: give the Connector's account 'Request Certificates'." ;;
      0x80094012) hint "$c CERTSRV_E_TEMPLATE_DENIED: the template's permissions do not let the Connector's account enroll."
                  hint "   Certificate Templates console > template > Security: give it 'Enroll'." ;;
      0x80094800) hint "$c CERTSRV_E_UNSUPPORTED_CERT_TYPE: the CA does not support this template."
                  hint "   Use the template *name* (not display name) and check the template is published on this CA." ;;
      0x80094801) hint "$c CERTSRV_E_NO_CERT_TYPE: the request has no template, which an enterprise CA requires." ;;
      0x80094001) hint "$c CERTSRV_E_BAD_REQUESTSUBJECT: the request subject name is invalid or too long." ;;
      0x80092013) hint "$c CRYPT_E_REVOCATION_OFFLINE: revocation check failed because the revocation server was offline."
                  hint "   Check the CA's CRL is published and reachable (pkiview.msc), then restart the CA service." ;;
      0x800706ba) hint "$c RPC_S_SERVER_UNAVAILABLE: the CONNECTOR SERVER could not reach the CA over RPC/DCOM."
                  hint "   This script sent: dc=\"${adcsCaHostname}\"  ca=\"${adcsCaInstanceName}\"  (config string ${adcsCaHostname}\\${adcsCaInstanceName})"
                  hint "   On the Connector server (not this Mac), run Test-AdcsRpc.ps1 -CaHost ${adcsCaHostname} -CaName \"${adcsCaInstanceName}\", or:"
                  hint "     certutil                       lists the CAs published in AD; compare 'Config:' with the line above"
                  hint "     certutil -config \"${adcsCaHostname}\\${adcsCaInstanceName}\" -ping   tests the CA's request interface over RPC"
                  hint "     Test-NetConnection ${adcsCaHostname} -Port 135   RPC endpoint mapper; DCOM then also needs the dynamic RPC ports"
                  hint "   Also: the name must resolve FROM the Connector server, and the CA service (CertSvc) must be running." ;;
      0x80070005) hint "$c E_ACCESSDENIED: access denied (DCOM permissions on the CA, or the Connector's account rights)." ;;
      *)          hint "$c: not in this script's table. On Windows: certutil -error $c" ;;
    esac
  done
}

# IIS substatus (only visible in the body when IIS detailed errors are on;
# always visible in the IIS log, sc-status/sc-substatus columns).
decodeIis() {
  case $1 in
    401.1)  hint "401.1 logon failed: the account in the client-cert mapping has a wrong/expired password or is locked." ;;
    401.2)  hint "401.2 logon failed due to server configuration: client-cert mapping auth not enabled, or another auth method is required." ;;
    403.4)  hint "403.4 SSL required." ;;
    403.7)  hint "403.7 client certificate required: IIS did not receive a client cert (not sent, or not requested in the handshake)." ;;
    403.12) hint "403.12 mapper denied access: the client cert is not in a one-to-one / many-to-one mapping." ;;
    403.13) hint "403.13 client certificate revoked." ;;
    403.16) hint "403.16 client certificate untrusted or invalid: its issuer is not in the Connector server's Trusted Root store, or the chain/revocation check failed." ;;
    403.17) hint "403.17 client certificate expired or not yet valid." ;;
    500.19) hint "500.19 IIS configuration is invalid (web.config / applicationHost.config)." ;;
    503*)   hint "503: the application pool is stopped or overloaded. Often its identity's password is wrong or expired (rapid-fail protection stops the pool)." ;;
  esac
}

openFolder() {
  isTrue "$openOutputFolder" && [[ -t 1 ]] || return 0
  if [[ "$(uname)" == "Darwin" ]]; then open "$1"
  elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$1" >/dev/null 2>&1; fi
  return 0
}

# --------------------------------------------------------------------------
# HTTP call wrapper: runs curl -v, keeps every artifact, shows what happened.
#   httpCall <id> <title> <withCert yes|no> <tls strict|insecure> <tlsMax ""|1.2> <method> <path> [bodyFile]
# Sets: hRc (curl exit), hCode (HTTP status, 000 if none), hBody, hErr, hIis
# --------------------------------------------------------------------------
curlWriteOut='http_code=%{http_code}\nhttp_version=%{http_version}\nremote_ip=%{remote_ip}\nssl_verify_result=%{ssl_verify_result}\ntime_namelookup=%{time_namelookup}\ntime_connect=%{time_connect}\ntime_appconnect=%{time_appconnect}\ntime_starttransfer=%{time_starttransfer}\ntime_total=%{time_total}\n'

httpCall() {
  local id=$1 title=$2 withCert=$3 tlsMode=$4 tlsMax=$5 method=$6 apiPath=$7 bodyFile=${8:-}
  local out="${workDir}/http-${id}" cfg="" args
  args=(--verbose --silent --show-error --http1.1 --connect-timeout 10 --max-time 120
        --request "$method" --dump-header "${out}.headers.txt" --output "${out}.body.txt"
        --write-out "$curlWriteOut")
  if [[ $tlsMode == strict ]]; then args+=(--cacert "$serverCertPem"); else args+=(--insecure); fi
  [[ -n "$tlsMax" ]] && args+=(--tls-max "$tlsMax")
  [[ -n "$bodyFile" ]] && args+=(--header "Content-Type: application/json" --data-binary "@${bodyFile}")
  if [[ $withCert == yes ]]; then
    # Password goes to curl on stdin, never on its command line.
    args+=(--cert-type P12 --config -)
    cfg=$(printf 'cert = "%s"\npass = "%s"\n' "$(cfgEsc "$clientCertForCurl")" "$(cfgEsc "$clientPfxPassword")")
  fi

  sub "$title"
  info "curl -X $method ${connectorUrl}${apiPath}"
  info "client cert: ${withCert} | TLS verification: ${tlsMode}${tlsMax:+ | max TLS ${tlsMax}} | HTTP/1.1"
  if [[ -n "$bodyFile" ]]; then echo "     request body:"; rawFile "$bodyFile"; fi

  printf '%s' "$cfg" | curl "${args[@]}" "${connectorUrl}${apiPath}" > "${out}.meta.txt" 2> "${out}.verbose.txt"
  hRc=$?
  hCode=$(sed -n 's/^http_code=//p' "${out}.meta.txt"); hCode=${hCode:-000}
  hBody=$(tr -d '\r' < "${out}.body.txt" 2>/dev/null)
  hErr=$(grep '^curl: (' "${out}.verbose.txt" | tail -1)
  hIis=$(printf '%s' "$hBody" | grep -oE 'HTTP Error [0-9]{3}(\.[0-9]+)?' | head -1 | awk '{print $3}')

  echo "     connection trace (curl -v):"
  if isTrue "$showRawOutput"; then
    grep -vE '^[{}] \[' "${out}.verbose.txt" | tr -d '\r' | raw
  else
    grep -E 'Trying|Connected to|SSL connection using|ALPN|subject:|issuer:|expire date|SSL certificate|Request CERT|CERT verify|Hello request|^> (GET|POST)|^< HTTP|^< Server|curl: \(' \
      "${out}.verbose.txt" | tr -d '\r' | raw
  fi
  echo "     response body:"
  if [[ -z "$hBody" ]]; then echo "     | <empty>"
  elif isJson "$hBody"; then jsonPretty "$hBody" | raw
  elif printf '%s' "$hBody" | grep -qi '<html'; then
    printf '%s\n' "$hBody" | sed -e 's/<[^>]*>//g' -e '/^[[:space:]]*$/d' | head -60 | raw
    echo "     | (HTML tags stripped; full body: ${out}.body.txt)"
  else printf '%s\n' "$hBody" | head -60 | raw; fi
  echo "     result: curl exit ${hRc}, HTTP ${hCode}${hIis:+ (IIS ${hIis})}, $(sed -n 's/^http_version=/HTTP version /p' "${out}.meta.txt" | head -1), total $(sed -n 's/^time_total=//p' "${out}.meta.txt")s (TLS done at $(sed -n 's/^time_appconnect=//p' "${out}.meta.txt")s)"
  [[ -n "$hErr" ]] && echo "     curl error: ${hErr}"
  return 0
}

# Explain a curl exit code in Connector terms.
explainCurl() {
  case $1 in
    6)  hint "curl 6: could not resolve ${connectorHost}." ;;
    7)  hint "curl 7: connection refused/failed: nothing listening, or a firewall." ;;
    28) hint "curl 28: timed out: firewall dropping packets, or the server hung." ;;
    35) hint "curl 35: TLS handshake failed. With a client cert this often means the server rejected it during the handshake." ;;
    55) hint "curl 55: send failed, connection reset: server dropped the connection (often a refused or missing client cert)." ;;
    56) hint "curl 56: connection reset while receiving. IIS commonly resets when the client cert is refused during renegotiation." ;;
    58) hint "curl 58: curl could not load the client cert: wrong password, or a legacy PFX with an OpenSSL 3 curl." ;;
    51|60) hint "curl $1: server cert not trusted by ${serverCertFileName}, or ${connectorHost} is not in its CN/SAN." ;;
    0)  : ;;
    *)  hint "curl exit $1: see 'man curl' EXIT CODES." ;;
  esac
}

# ==========================================================================
# Start
# ==========================================================================
scriptDir="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null && pwd)"
certDir="${scriptDir}${certSubFolder:+/${certSubFolder}}"
serverCertPath="${certDir}/${serverCertFileName}"
clientCertPath="${certDir}/${clientCertFileName}"
[[ -n "$issuingCaCertFile" && "$issuingCaCertFile" != /* ]] && issuingCaCertFile="${scriptDir}/${issuingCaCertFile}"

connectorHost=${connectorHostPort%%:*}
if [[ "$connectorHostPort" == *:* ]]; then connectorPort=${connectorHostPort##*:}; else connectorPort=443; fi
connectorUrl="https://${connectorHost}:${connectorPort}"
subjSafe=$(printf '%s' "$subject" | tr -c 'A-Za-z0-9_@-' '_')

workDir="${scriptDir}/ADCSC-diag-$(date +%Y%m%d-%H%M%S)-$$"
if ! mkdir "$workDir"; then echo "Cannot create work folder ${workDir}"; exit 1; fi
logFile="${workDir}/adcsc-diagnostic.log"
exec > >(tee -a "$logFile") 2>&1

section "AD CS Connector diagnostic  $(date '+%Y-%m-%d %H:%M:%S %Z')"
info "Connector URL : ${connectorUrl}"
info "CA (dc\\ca)    : ${adcsCaHostname}\\${adcsCaInstanceName}"
info "Template      : ${adcsCaTemplate:-<none: standalone CA>}"
info "Test subject  : /CN=${subject}"
info "Work folder   : ${workDir}"
info "Log file      : ${logFile}"

# ==========================================================================
section "0. Environment"
# ==========================================================================
info "OS      : $(uname -srm)$( [[ "$(uname)" == Darwin ]] && command -v sw_vers >/dev/null && echo " / macOS $(sw_vers -productVersion)")"
info "bash    : ${BASH_VERSION}"
info "openssl : $(openssl version 2>&1)  ($(command -v openssl))"
info "curl    : $(curl --version 2>&1 | head -1)"
info "JSON    : ${jsonParser:-none}"
proxyVars=$(env | grep -iE '^(https?|all)_proxy=' | sed 's/=.*//' | tr '\n' ' ')
if [[ -n "$proxyVars" ]]; then
  info "Proxy variables set: ${proxyVars}(no_proxy: ${no_proxy:-${NO_PROXY:-<unset>}})"
  info "curl's trace in section 6 shows whether it goes through the proxy for ${connectorHost}."
  warn "Environment" "A proxy is configured. If curl uses it for the Connector, TLS client-cert auth cannot pass through an intercepting proxy."
fi
[[ -z "$jsonParser" ]] && warn "Environment" "No JSON parser (jq / osascript / python3): Connector responses will be shown but not interpreted."

configOk=true
[[ "$connectorPort" =~ ^[0-9]+$ ]] || { fail "Settings" "Bad port in connectorHostPort '${connectorHostPort}'."; configOk=false; }
[[ "$connectorHost" == *_* ]] && warn "Settings" "'${connectorHost}' contains '_', which is not valid in a host name; some TLS clients reject it."
for v in subject adcsCaHostname adcsCaInstanceName adcsCaTemplate; do
  [[ "${!v}" == *[[:cntrl:]]* ]] && { fail "Settings" "'$v' contains control characters."; configOk=false; }
done
[[ -z "$subject" || "$subject" == */* || "$subject" == *\\* ]] && { fail "Settings" "subject must be non-empty and contain no '/' or '\\'."; configOk=false; }
placeholders=""
[[ "$adcsCaHostname" == "adcs.my.org" ]] && placeholders="${placeholders} adcsCaHostname"
[[ "$adcsCaInstanceName" == "My Issuing CA" ]] && placeholders="${placeholders} adcsCaInstanceName"
[[ "$connectorHostPort" == "adcs-connector.my.org" ]] && placeholders="${placeholders} connectorHostPort"
if [[ -n "$placeholders" ]]; then
  fail "Settings" "Still the example value(s):${placeholders}. Edit SETTINGS at the top of the script."
  hint "adcsCaHostname / adcsCaInstanceName are sent to the Connector as the CA to contact (\"dc\" and \"ca\")."
  hint "Wrong values make the Connector fail with errors such as 0x800706BA (RPC server unavailable)."
  configOk=false
fi
isTrue "$configOk" && pass "Settings" "Settings look syntactically valid."

# ==========================================================================
section "1. Local inputs (installer outputs)"
# ==========================================================================
serverCertPem=""
sub "Server cert: ${serverCertPath}"
if [[ ! -f "$serverCertPath" ]]; then
  fail "Inputs" "Server cert not found: ${serverCertPath}"
  hint "Strict-TLS checks will be skipped."
else
  serverCertPem="${workDir}/supplied-server-cert.pem"
  if openssl x509 -inform der -in "$serverCertPath" -out "$serverCertPem" 2>/dev/null; then fmt=DER
  elif openssl x509 -inform pem -in "$serverCertPath" -out "$serverCertPem" 2>/dev/null; then fmt=PEM
  else fmt=""; fi
  if [[ -z "$fmt" ]]; then
    fail "Inputs" "${serverCertFileName} is neither a DER nor PEM certificate."; serverCertPem=""
  else
    pass "Inputs" "${serverCertFileName} parsed (${fmt})."
    certSummary "$serverCertPem"
    isTrue "$showRawOutput" && { echo "     full dump:"; openssl x509 -in "$serverCertPem" -noout -text | raw; }
    checkExpiry "$serverCertPem" "Inputs" "Supplied server cert"
    if [[ "$(certField "$serverCertPem" subject)" == "$(certField "$serverCertPem" issuer)" ]]; then
      info "Self-signed: yes (as created by the Connector installer by default)."
    else
      info "Self-signed: no (issued by: $(certField "$serverCertPem" issuer))."
    fi
    if nameInCert "$serverCertPem" "$connectorHost"; then
      pass "Inputs" "'${connectorHost}' is covered by the supplied cert's SAN/CN."
    elif certExt "$serverCertPem" 'Basic Constraints' | grep -q 'CA:TRUE'; then
      info "Supplied cert is a CA cert; the host name is checked against the live cert in section 5."
    else
      warn "Inputs" "'${connectorHost}' is NOT in the supplied cert's SAN/CN. Clients that check host names will reject the Connector."
      hint "Use the exact FQDN the installer was run with, or re-issue the IIS cert."
    fi
  fi
fi

clientOk=false; legacyOpt=""; clientCertForCurl="$clientCertPath"
sub "Client identity: ${clientCertPath}"
if [[ ! -f "$clientCertPath" ]]; then
  fail "Inputs" "Client identity not found: ${clientCertPath}"
  hint "Client-auth and CA tests will be skipped."
else
  if [[ -z "$clientPfxPassword" && -t 0 ]]; then
    read -r -s -p "  Password for ${clientCertFileName}: " clientPfxPassword < /dev/tty; echo
  fi
  if [[ -z "$clientPfxPassword" ]]; then
    fail "Inputs" "No password for ${clientCertFileName} (set ADCSC_CLIENT_PFX_PASSWORD)."
  elif pw "$clientPfxPassword" | openssl pkcs12 -in "$clientCertPath" -passin stdin -noout 2>"${workDir}/pfx-open.err"; then
    clientOk=true; pass "Inputs" "${clientCertFileName} opens with the supplied password."
  elif pw "$clientPfxPassword" | openssl pkcs12 -legacy -in "$clientCertPath" -passin stdin -noout 2>/dev/null; then
    clientOk=true; legacyOpt="-legacy"
    warn "Inputs" "${clientCertFileName} uses legacy encryption (e.g. RC2-40): OpenSSL 3 needs -legacy and an OpenSSL 3 curl cannot load it."
    if isTrue "$autoConvertLegacyPfx"; then
      clientCertForCurl="${workDir}/client-cert-reencrypted.p12"
      # Key and certs go through separate pipes (never written to disk decrypted).
      openssl pkcs12 -export -out "$clientCertForCurl" -passout stdin \
        -inkey <(openssl pkcs12 -legacy -in "$clientCertPath" -passin stdin -nocerts -nodes < <(pw "$clientPfxPassword") 2>/dev/null) \
        -in    <(openssl pkcs12 -legacy -in "$clientCertPath" -passin stdin -nokeys        < <(pw "$clientPfxPassword") 2>/dev/null) \
        < <(pw "$clientPfxPassword") 2>"${workDir}/pfx-reencrypt.err"
      if [[ -s "$clientCertForCurl" ]]; then
        info "Made a re-encrypted working copy for curl (same password): ${clientCertForCurl}"
        hint "This is a local-tool issue, not a Connector fault. Jamf Pro itself may read the original fine."
      else
        clientCertForCurl="$clientCertPath"; warn "Inputs" "Could not re-encrypt the legacy PFX; curl may fail with exit 58."
      fi
    fi
  else
    fail "Inputs" "${clientCertFileName} does not open: wrong password, or not a PKCS#12 file."
    raw < "${workDir}/pfx-open.err"
  fi

  if isTrue "$clientOk"; then
    clientCertPem="${workDir}/client-cert-public.pem"
    pw "$clientPfxPassword" | openssl pkcs12 $legacyOpt -in "$clientCertPath" -passin stdin -nokeys 2>/dev/null \
      | sed -n '/-BEGIN CERTIFICATE-/,/-END CERTIFICATE-/p' > "${workDir}/client-pfx-all-certs.pem"
    pw "$clientPfxPassword" | openssl pkcs12 $legacyOpt -in "$clientCertPath" -passin stdin -nokeys -clcerts 2>/dev/null \
      | sed -n '/-BEGIN CERTIFICATE-/,/-END CERTIFICATE-/p' > "$clientCertPem"
    info "Certificates in PFX: $(grep -c 'BEGIN CERTIFICATE' "${workDir}/client-pfx-all-certs.pem")"
    if [[ -s "$clientCertPem" ]]; then
      certSummary "$clientCertPem"
      isTrue "$showRawOutput" && { echo "     full dump:"; openssl x509 -in "$clientCertPem" -noout -text | raw; }
      checkExpiry "$clientCertPem" "Inputs" "Client cert"
      eku=$(certExt "$clientCertPem" 'Extended Key Usage')
      if [[ -n "$eku" && "$eku" != *"Client Authentication"* ]]; then
        warn "Inputs" "Client cert has an EKU without 'TLS Web Client Authentication' (${eku})."
      fi
      # Does the private key match the cert? (key is only piped, never shown)
      keyHash=$(pw "$clientPfxPassword" | openssl pkcs12 $legacyOpt -in "$clientCertPath" -passin stdin -nocerts -nodes 2>/dev/null \
                | openssl pkey -pubout 2>/dev/null | openssl sha256 | sed 's/^.*= *//')
      crtHash=$(openssl x509 -in "$clientCertPem" -noout -pubkey | openssl sha256 | sed 's/^.*= *//')
      if [[ -n "$keyHash" && "$keyHash" == "$crtHash" ]]; then pass "Inputs" "Client PFX contains the private key matching its cert."
      else fail "Inputs" "Client PFX has no private key, or the key does not match the cert."; fi
      mappingB64="${workDir}/client-cert-for-iis-mapping.txt"
      sed '1d;$d' "$clientCertPem" | tr -d '\n' > "$mappingB64"
      info "The IIS one-to-one mapping must contain exactly this cert (single-line base64 saved to:"
      info "  ${mappingB64})"
    else
      fail "Inputs" "No end-entity certificate found inside ${clientCertFileName}."
    fi
  fi
fi

# ==========================================================================
section "2. DNS"
# ==========================================================================
netOk=true
if [[ "$connectorHost" =~ ^[0-9.]+$ || "$connectorHost" == *:* ]]; then
  info "Connector host is an IP literal; DNS not used."
  warn "DNS" "Using an IP address: TLS host-name checks will fail unless the cert lists that IP."
else
  resolved=""
  if [[ "$(uname)" == "Darwin" ]] && command -v dscacheutil >/dev/null 2>&1; then
    dscacheutil -q host -a name "$connectorHost" > "${workDir}/dns.txt" 2>&1
    resolved=$(awk '/^ip(v6)?_address:/{print $2}' "${workDir}/dns.txt" | tr '\n' ' ')
  elif command -v getent >/dev/null 2>&1; then
    getent ahosts "$connectorHost" > "${workDir}/dns.txt" 2>&1
    resolved=$(awk '{print $1}' "${workDir}/dns.txt" | sort -u | tr '\n' ' ')
  else
    echo "(no system resolver tool found)" > "${workDir}/dns.txt"
  fi
  isTrue "$showRawOutput" && rawFile "${workDir}/dns.txt"
  if [[ -n "$resolved" ]]; then
    pass "DNS" "${connectorHost} resolves to: ${resolved}"
    [[ $(printf '%s' "$resolved" | wc -w) -gt 1 ]] && info "Several addresses: each may be a different server/binding. Jamf Pro may hit any of them."
  else
    fail "DNS" "${connectorHost} does not resolve from this machine."
    hint "Note: Jamf Pro (and Jamf Cloud) resolve it from their own network, which may differ."
    netOk=false
  fi
fi
info "The CA host '${adcsCaHostname}' is resolved by the Connector server, not by this machine; it is not tested here."

# ==========================================================================
section "3. TCP"
# ==========================================================================
if ! isTrue "$netOk"; then
  skip "TCP" "Skipped (no DNS)."
else
  ( exec 3<>"/dev/tcp/${connectorHost}/${connectorPort}" ) 2>"${workDir}/tcp.err" & tcpPid=$!
  ( sleep 5; kill -HUP "$tcpPid" ) 2>/dev/null & watcherPid=$!
  if wait "$tcpPid" 2>/dev/null; then
    pass "TCP" "Connected to ${connectorHost}:${connectorPort}."
  else
    fail "TCP" "Cannot connect to ${connectorHost}:${connectorPort} within 5s."
    rawFile "${workDir}/tcp.err"
    hint "Firewall, wrong port, or IIS has no HTTPS binding on this port."
    netOk=false
  fi
  kill "$watcherPid" 2>/dev/null; wait "$watcherPid" 2>/dev/null
fi

# ==========================================================================
section "4. TLS handshake (openssl s_client, no client cert)"
# ==========================================================================
tlsOk=false; liveLeaf="${workDir}/live-leaf.pem"; liveChain="${workDir}/live-chain.pem"
if ! isTrue "$netOk"; then
  skip "TLS" "Skipped (no TCP connection)."
else
  sClient="${workDir}/s_client-sni.txt"
  caOpt=(); [[ -n "$serverCertPem" ]] && caOpt=(-CAfile "$serverCertPem")
  echo | openssl s_client -showcerts -servername "$connectorHost" ${caOpt[@]+"${caOpt[@]}"} \
     -connect "${connectorHost}:${connectorPort}" > "$sClient" 2>&1
  sed -n '/-BEGIN CERTIFICATE-/,/-END CERTIFICATE-/p' "$sClient" > "$liveChain"
  awk '/-BEGIN CERTIFICATE-/{n++} n==1' "$liveChain" | sed -n '1,/-END CERTIFICATE-/p' > "$liveLeaf"

  echo "     s_client output (PEM blocks omitted; saved in ${sClient}):"
  if isTrue "$showRawOutput"; then
    sed '/-BEGIN CERTIFICATE-/,/-END CERTIFICATE-/d' "$sClient" | raw
  else
    grep -E '^ *[0-9]+ s:|^ +i:|Protocol *:|Cipher is|Verify return|client certificate CA names|^(CN|DC|OU|O) ?=' "$sClient" | raw
  fi

  if [[ ! -s "$liveLeaf" ]]; then
    fail "TLS" "No certificate received: the port does not speak TLS, or the handshake failed."
    hint "Check the IIS site has an https binding on ${connectorPort} with a certificate selected."
  else
    tlsOk=true
    proto=$(grep -E '^(New|Reused), ' "$sClient" | head -1)
    pass "TLS" "Handshake reached the server certificate (${proto:-protocol not reported})."
    sub "Certificate the Connector presents"
    certSummary "$liveLeaf"
    info "Chain sent by server: $(grep -c 'BEGIN CERTIFICATE' "$liveChain") cert(s)"
    grep -E '^ *[0-9]+ s:|^ +i:' "$sClient" | raw
    checkExpiry "$liveLeaf" "TLS" "Connector's TLS cert"

    # Does the server ask for a client cert during the initial handshake?
    caNames=$(awk '/^Acceptable client certificate CA names/{f=1;next} f&&/^(Requested|Client Certificate Types|Shared|Peer|---)/{f=0} f' "$sClient")
    if [[ -n "$caNames" ]]; then
      info "Server requests a client cert in the handshake. Acceptable issuer (CA) names:"
      printf '%s\n' "$caNames" | raw
      if [[ -n "${clientCertPem:-}" && -s "${clientCertPem:-}" ]]; then
        clientIssuer=$(certField "$clientCertPem" issuer | sed 's/ //g')
        if printf '%s\n' "$caNames" | sed 's/ //g' | grep -qxF "$clientIssuer"; then
          pass "TLS" "The client cert's issuer is in the server's acceptable CA list."
        else
          warn "TLS" "The client cert's issuer ($(certField "$clientCertPem" issuer)) is NOT in the server's acceptable CA list."
          hint "IIS builds that list from the Connector server's Trusted Root store; a client may not send a cert whose issuer is not listed."
        fi
      fi
    elif grep -q 'No client certificate CA names sent' "$sClient"; then
      info "Server requested a client cert but sent no acceptable-CA list."
    else
      info "No client-cert request in the initial handshake. IIS can ask later (TLS renegotiation), which is why curl here uses HTTP/1.1."
    fi

    # SNI vs no-SNI: IIS can bind a different cert per host name.
    echo | openssl s_client -connect "${connectorHost}:${connectorPort}" > "${workDir}/s_client-nosni.txt" 2>&1
    noSniFp=$(sed -n '/-BEGIN CERTIFICATE-/,/-END CERTIFICATE-/p' "${workDir}/s_client-nosni.txt" | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^[^=]*=//')
    if [[ -z "$noSniFp" ]]; then
      info "Without SNI the server returned no certificate (SNI-only binding). Clients must send SNI."
    elif [[ "$noSniFp" != "$(certFp "$liveLeaf" sha256)" ]]; then
      warn "TLS" "The server presents a DIFFERENT cert without SNI than with SNI (SHA-256 ${noSniFp})."
      hint "Check the IIS https bindings ('Require Server Name Indication') and which cert each binding uses."
    else
      pass "TLS" "Same cert with and without SNI."
    fi

    # Protocol support
    for v in 1_2 1_3; do
      if echo | openssl s_client "-tls${v}" -servername "$connectorHost" -connect "${connectorHost}:${connectorPort}" 2>&1 \
           | grep -qE 'Cipher is [A-Z0-9]|Cipher *: [A-Z0-9]'; then
        info "TLS ${v/_/.}: supported"
      else
        info "TLS ${v/_/.}: not negotiated (unsupported by server, or by this openssl)"
      fi
    done
  fi
fi

# ==========================================================================
section "5. Trust: live cert vs ${serverCertFileName}"
# ==========================================================================

if ! isTrue "$tlsOk"; then
  skip "Trust" "Skipped (no TLS certificate received)."
elif [[ -z "$serverCertPem" ]]; then
  skip "Trust" "Skipped (no usable ${serverCertFileName})."
else
  info "Live cert SHA-256    : $(certFp "$liveLeaf" sha256)"
  info "Supplied cert SHA-256: $(certFp "$serverCertPem" sha256)"
  if [[ "$(certFp "$liveLeaf" sha256)" == "$(certFp "$serverCertPem" sha256)" ]]; then
    pass "Trust" "The Connector presents exactly the cert in ${serverCertFileName}."
  elif openssl verify -CAfile "$serverCertPem" -untrusted "$liveChain" "$liveLeaf" > "${workDir}/verify.txt" 2>&1; then
    pass "Trust" "The Connector's cert chains to ${serverCertFileName} (used as a CA)."
  else
    fail "Trust" "The live cert neither matches nor chains to ${serverCertFileName}."
    rawFile "${workDir}/verify.txt"
    hint "Jamf Pro is given ${serverCertFileName} to trust the Connector, so it will most likely reject this server."
    hint "Causes: IIS binding changed to another cert, cert renewed after upload, wrong file, or a TLS-inspecting proxy."
  fi
  if nameInCert "$liveLeaf" "$connectorHost"; then
    pass "Trust" "'${connectorHost}' matches the live cert's SAN/CN."
  else
    fail "Trust" "'${connectorHost}' is NOT in the live cert's SAN/CN ($(certExt "$liveLeaf" 'Subject Alternative Name' | tr '\n' ' '))."
    hint "Clients that verify host names (curl strict mode below, and likely Jamf Pro) will reject the connection."
  fi
fi

# ==========================================================================
section "6. Client authentication probes (GET only: nothing reaches the CA)"
# ==========================================================================
apiPath="/api/v1/certificate/request"
authOk=false; postTls=insecure; postTlsMax=""
if ! isTrue "$tlsOk"; then
  skip "ClientAuth" "Skipped (no TLS)."
elif ! isTrue "$runClientAuthProbes"; then
  skip "ClientAuth" "Disabled in settings."
else
  # P1: is IIS answering at all?
  httpCall p1-root "P1  GET /  (no client cert)" no insecure "" GET "/"
  info "Server header: $(grep -i '^Server:' "${workDir}/http-p1-root.headers.txt" 2>/dev/null | tr -d '\r' | head -1)"

  # Scoring is deferred until P2-P4 have run: on IIS / Windows Server 2022 a
  # TLS 1.3 connection is reset whenever IIS asks for a client cert after the
  # handshake, with or without a cert, which would otherwise be misread.
  classifyNoCert() {  # code rc iis err
    case $1 in
      401|403) pass "ClientAuth" "API refuses requests without a client cert (HTTP $1${3:+, IIS $3})."
               [[ -n "$3" ]] && info "($3 is the expected answer to a request without a client cert.)" ;;
      000)     if (( $2 == 35 || $2 == 55 || $2 == 56 || $2 == 16 )); then
                 pass "ClientAuth" "Server drops connections without a client cert at the TLS layer (curl $2)."
               else
                 fail "ClientAuth" "No HTTP response without a client cert (curl $2): $4"; explainCurl "$2"
               fi ;;
      503)     fail "HTTP" "IIS answers 503 even before authentication."; decodeIis 503 ;;
      404)     warn "ClientAuth" "API path returns 404 without a client cert: Connector app may not be deployed on this site/port." ;;
      *)       warn "ClientAuth" "API answered HTTP $1 WITHOUT a client cert: client-cert authentication may not be enforced." ;;
    esac
  }
  classifyWithCert() {  # code rc iis err label
    case $1 in
      401|403) fail "ClientAuth" "IIS rejected the client cert$5 (HTTP $1${3:+, IIS $3})."; decodeIis "$3"
               hint "Check: IIS > site > SSL Settings (Require SSL, client certs Require),"
               hint "Configuration Editor > system.webServer/security/authentication/iisClientCertificateMappingAuthentication:"
               hint "enabled=True, oneToOneMappings contains this client cert (section 1) with a valid account/password."
               hint "The IIS log (%SystemDrive%\\inetpub\\logs\\LogFiles\\W3SVC<id>) shows sc-substatus, e.g. 403.16, 401.1." ;;
      503)     fail "HTTP" "IIS returned 503 to an authenticated request."; decodeIis 503 ;;
      000)     fail "ClientAuth" "No HTTP response with the client cert$5 (curl $2): $4"; explainCurl "$2" ;;
      404)     warn "ClientAuth" "Client cert accepted$5, but the API path returned 404: the Connector app may not be deployed here."; authOk=true ;;
      5??)     warn "ClientAuth" "Client cert accepted$5, but the app returned HTTP $1 to a GET (see body)."; authOk=true ;;
      *)       pass "ClientAuth" "Client cert accepted$5: the request reached the Connector app (GET answered $1, a 405 is normal)."; authOk=true ;;
    esac
  }

  # P2: is a client cert required for the API?
  httpCall p2-nocert "P2  GET API without a client cert (expect refusal)" no insecure "" GET "$apiPath"
  p2Code=$hCode; p2Rc=$hRc; p2Iis=$hIis; p2Err=$hErr

  if ! isTrue "$clientOk"; then
    classifyNoCert "$p2Code" "$p2Rc" "$p2Iis" "$p2Err"
    skip "ClientAuth" "Client-cert probes skipped (client identity unusable)."
  else
    # P3: with our client cert, default TLS, not verified (isolates auth from trust)
    httpCall p3-cert "P3  GET API with the client cert (default TLS, not verified)" yes insecure "" GET "$apiPath"
    p3Code=$hCode; p3Rc=$hRc; p3Iis=$hIis; p3Err=$hErr

    # P4: same, TLS capped at 1.2
    httpCall p4-tls12 "P4  Same as P3, TLS capped at 1.2" yes insecure 1.2 GET "$apiPath"
    p4Code=$hCode; p4Rc=$hRc; p4Iis=$hIis; p4Err=$hErr

    p3Proto=$(grep -oE 'SSL connection using TLSv[0-9.]+' "${workDir}/http-p3-cert.verbose.txt" | head -1 | sed 's/.* //')
    if [[ "$p3Code" == 000 ]] && (( p3Rc == 35 || p3Rc == 55 || p3Rc == 56 )) && [[ "$p4Code" != 000 ]]; then
      # TLS 1.3 renegotiation problem: judge authentication on TLS 1.2 instead.
      postTlsMax=1.2
      warn "TLS1.3" "Client-cert requests are RESET over ${p3Proto:-the default TLS version} (curl ${p3Rc}) but answered over TLS 1.2 (HTTP ${p4Code})."
      hint "Known IIS/HTTP.sys behaviour (Windows Server 2022 and earlier): TLS 1.3 has no renegotiation, so when IIS asks for the"
      hint "client cert after the handshake, HTTP.sys resets the connection. Any client that negotiates TLS 1.3 fails this way;"
      hint "whether Jamf Pro does depends on its TLS client and settings. Fix on the Connector server, either:"
      hint "  a) request the cert in the initial handshake: 'netsh http show sslcert' to find the binding, then"
      hint "     netsh http update sslcert hostnameport=${connectorHost}:${connectorPort} (or ipport=0.0.0.0:${connectorPort}) certhash=<thumbprint>"
      hint "     appid={<appid>} certstorename=MY clientcertnegotiation=enable   (copy certhash/appid from the show output), or"
      hint "  b) disable TLS 1.3 (and HTTP/2) on the site's https binding in IIS Manager."
      hint "All further tests use TLS 1.2."
      httpCall p2b-nocert-tls12 "P2b P2 repeated with TLS capped at 1.2" no insecure 1.2 GET "$apiPath"
      classifyNoCert "$hCode" "$hRc" "$hIis" "$hErr"
      classifyWithCert "$p4Code" "$p4Rc" "$p4Iis" "$p4Err" " over TLS 1.2"
    else
      classifyNoCert "$p2Code" "$p2Rc" "$p2Iis" "$p2Err"
      classifyWithCert "$p3Code" "$p3Rc" "$p3Iis" "$p3Err" ""
      if [[ "$p4Code" != "$p3Code" ]]; then
        warn "ClientAuth" "Result differs by TLS version: default TLS -> HTTP ${p3Code} (curl ${p3Rc}), TLS 1.2 -> HTTP ${p4Code} (curl ${p4Rc})."
        if ! isTrue "$authOk" && [[ "$p4Code" != 401 && "$p4Code" != 403 && "$p4Code" != 000 ]]; then
          authOk=true; postTlsMax=1.2; hint "Client auth works over TLS 1.2 only. Further tests use TLS 1.2."
        fi
      else
        info "TLS 1.2 gives the same result (HTTP ${p4Code})."
      fi
    fi

    # P5: with strict TLS verification, i.e. trusting only adcs-proxy-ca.cer
    if [[ -n "$serverCertPem" ]]; then
      httpCall p5-strict "P5  Same as P3, TLS verified against ${serverCertFileName} (closest to Jamf Pro)" yes strict "$postTlsMax" GET "$apiPath"
      if (( hRc == 60 || hRc == 51 )); then
        fail "Trust" "Strict TLS fails: ${hErr}"; explainCurl "$hRc"
        hint "Continuing with --insecure so the CA layers can still be tested."
      elif (( hRc == 0 )); then
        pass "Trust" "Strict TLS verification (cert + host name) succeeds with ${serverCertFileName}."; postTls=strict
      else
        warn "Trust" "Strict-TLS probe failed for another reason (curl ${hRc}): ${hErr}"
      fi
    else
      skip "Trust" "Strict TLS probe skipped (no ${serverCertFileName})."
    fi
  fi
fi

# ==========================================================================
section "7. Certificate request (CSR -> Connector -> CA)"
# ==========================================================================
requestId=""
canTalk=false
isTrue "$tlsOk" && isTrue "$clientOk" && canTalk=true
if ! isTrue "$canTalk"; then
  skip "Request" "Skipped (needs TLS and a usable client identity)."
elif ! isTrue "$submitCsr"; then
  skip "Request" "Disabled in settings (submitCsr=false)."
elif [[ -n "$retrieveOnlyRequestId" ]]; then
  requestId=$retrieveOnlyRequestId
  info "retrieveOnlyRequestId set: skipping the CSR, retrieving request ${requestId}."
else
  isTrue "$authOk" || warn "Request" "Client-auth probes did not pass; trying the real request anyway to capture the Connector's answer."
  [[ "$postTls" == insecure ]] && info "Using --insecure for this request (strict TLS was not confirmed above)."

  sub "Generating test key + CSR"
  keyPath="${workDir}/test-${subjSafe}.key"; csrPath="${workDir}/test-${subjSafe}.csr"
  if openssl req -new -newkey rsa:2048 -nodes -keyout "$keyPath" -out "$csrPath" -subj "/CN=${subject}" 2>"${workDir}/req.err"; then
    pass "Request" "CSR created for /CN=${subject} (RSA 2048)."
    isTrue "$showRawOutput" && { openssl req -in "$csrPath" -noout -text | raw; rawFile "$csrPath"; }
  else
    fail "Request" "openssl req failed."; rawFile "${workDir}/req.err"; csrPath=""
  fi

  if [[ -n "$csrPath" ]]; then
    # PEM body without BEGIN/END; line breaks JSON-encoded as \n.
    csrBody=$(sed '1d;$d' "$csrPath")
    reqJson="${workDir}/request-body.json"
    if [[ "$jsonParser" == jq ]]; then
      jq -n --arg p "$csrBody" --arg t "$adcsCaTemplate" --arg dc "$adcsCaHostname" --arg ca "$adcsCaInstanceName" \
        '{pkcs10:$p, template:$t, config:{dc:$dc, ca:$ca}}' > "$reqJson"
    else
      printf '{"pkcs10":"%s","template":"%s","config":{"dc":"%s","ca":"%s"}}\n' \
        "$(printf '%s\n' "$csrBody" | awk 'NR>1{printf "\\n"}{printf "%s",$0}')" \
        "$(jsonEscape "$adcsCaTemplate")" "$(jsonEscape "$adcsCaHostname")" "$(jsonEscape "$adcsCaInstanceName")" > "$reqJson"
    fi

    httpCall post-request "POST ${apiPath}" yes "$postTls" "$postTlsMax" POST "$apiPath" "$reqJson"
    if [[ "$hCode" == 000 ]]; then
      fail "Request" "No HTTP response (curl ${hRc}): ${hErr}"; explainCurl "$hRc"
    elif [[ "$hCode" != 2?? ]]; then
      fail "Request" "HTTP ${hCode}${hIis:+ (IIS ${hIis})} from the Connector."
      decodeIis "${hIis:-$hCode}"; decodeHresults "$hBody"
      [[ "$hCode" == 400 ]] && hint "400: the Connector could not parse/accept the body. Compare it with the request body above."
      [[ "$hCode" == 500 ]] && hint "500: unhandled error in the Connector. Windows Event Viewer on the Connector (Application log) has details."
    fi
    # Interpret the JSON whatever the HTTP status: the Connector may put CA errors in a 2xx or 5xx body.
    reqStatus=$(jsonGet "$hBody" request-status status)
    reqMessage=$(jsonGet "$hBody" request-status message)
    reqIdRaw=$(jsonGet "$hBody" request-id)
    if [[ -n "$hBody" ]] && ! isJson "$hBody"; then
      fail "Connector" "Response is not JSON (an IIS/ASP.NET error page or a proxy answered instead of the Connector API)."
    elif [[ -n "$reqStatus" ]]; then
      info "request-status.status : ${reqStatus}"
      info "request-status.message: ${reqMessage}"
      info "request-id            : ${reqIdRaw:-<absent>}"
      case $reqStatus in
        CR_DISP_ISSUED)           pass "CA" "CA issued the certificate immediately (request ${reqIdRaw})." ;;
        CR_DISP_ISSUED_OUT_OF_BAND) pass "CA" "CA reports issued out of band (request ${reqIdRaw})." ;;
        CR_DISP_UNDER_SUBMISSION) warn "CA" "Request ${reqIdRaw} is PENDING: the CA/template requires CA manager approval."
                                  hint "Nothing can be retrieved until someone approves it. To finish this test: certsrv > Pending Requests > Issue, then re-run with retrieveOnlyRequestId=${reqIdRaw}."
                                  hint "Permanent fix: template > Issuance Requirements > clear 'CA certificate manager approval' (enterprise CA),"
                                  hint "or CA > Properties > Policy Module > 'automatically issue' (standalone CA)." ;;
        CR_DISP_DENIED)           fail "CA" "CA DENIED the request: ${reqMessage:0:240}"
                                  hint "certsrv > Failed Requests > find the request > 'Request Status Code' / 'Request Disposition Message' columns."
                                  hint "Typical: Connector's account lacks Request Certificates (CA) or Enroll (template); wrong template; policy module rule." ;;
        INTERNAL_ERROR)           fail "Connector" "INTERNAL_ERROR from the Connector: ${reqMessage:0:240}"
                                  case $reqMessage in
                                    *CCertRequest::Submit*)  hint "Failed in CCertRequest::Submit (submitting to the CA)." ;;
                                    *CCertRequest::Retrieve*) hint "Failed in CCertRequest::RetrievePending." ;;
                                  esac ;;
        *)                        fail "CA" "Unrecognised status '${reqStatus}': ${reqMessage:0:240}" ;;
      esac
      decodeHresults "$reqMessage"
      [[ "$reqIdRaw" =~ ^[1-9][0-9]*$ ]] && requestId=$reqIdRaw
    elif [[ "$hCode" == 2?? ]]; then
      fail "Connector" "2xx response without the expected request-status field."
    fi
  fi
fi

# ==========================================================================
section "8. Retrieval (request ID -> issued certificate)"
# ==========================================================================
crtPath=""
if [[ -z "$requestId" ]]; then
  skip "Retrieve" "Skipped (no request ID to retrieve)."
else
  retJson="${workDir}/retrieve-body.json"
  printf '{"request-id":%s,"config":{"dc":"%s","ca":"%s"}}\n' "$requestId" \
    "$(jsonEscape "$adcsCaHostname")" "$(jsonEscape "$adcsCaInstanceName")" > "$retJson"
  attempt=0
  while :; do
    httpCall "post-retrieve-${attempt}" "POST /api/v1/certificate/retrieve (attempt $((attempt + 1)))" yes "$postTls" "$postTlsMax" POST /api/v1/certificate/retrieve "$retJson"
    retStatus=$(jsonGet "$hBody" request-status status)
    retMessage=$(jsonGet "$hBody" request-status message)
    x509b64=$(jsonGet "$hBody" x509 | tr -d '\r\n \t')
    [[ -n "$x509b64" ]] && break
    if [[ "$retStatus" == CR_DISP_UNDER_SUBMISSION ]] && (( attempt < pendingRetries )); then
      attempt=$((attempt + 1)); info "Pending; waiting ${pendingWaitSeconds}s..."; sleep "$pendingWaitSeconds"; continue
    fi
    break
  done
  if [[ "$hCode" == 000 ]]; then
    fail "Retrieve" "No HTTP response (curl ${hRc}): ${hErr}"; explainCurl "$hRc"
  elif [[ "$hCode" != 2?? ]]; then
    fail "Retrieve" "HTTP ${hCode}${hIis:+ (IIS ${hIis})}."; decodeIis "${hIis:-$hCode}"; decodeHresults "$hBody"
  elif [[ -z "$x509b64" ]]; then
    info "status: ${retStatus:-<none>}  message: ${retMessage:-<none>}"
    case $retStatus in
      CR_DISP_UNDER_SUBMISSION) warn "Retrieve" "Request ${requestId} still pending CA manager approval: no certificate yet." ;;
      CR_DISP_DENIED)           fail "Retrieve" "Request ${requestId} was denied." ;;
      CR_DISP_ISSUED*)          fail "Retrieve" "Status says ISSUED but the x509 field is empty: Connector/CA inconsistency (check the Connector's event log)." ;;
      *)                        fail "Retrieve" "No certificate in the response (status '${retStatus:-none}')." ;;
    esac
    decodeHresults "$retMessage"
  else
    crtPath="${workDir}/issued-${subjSafe}.crt"
    { echo "-----BEGIN CERTIFICATE-----"
      printf '%s' "$x509b64" | tr -d '\r\n \t' | fold -w 64; echo
      echo "-----END CERTIFICATE-----"; } > "$crtPath"
    if openssl x509 -in "$crtPath" -noout 2>/dev/null; then
      pass "Retrieve" "Certificate for request ${requestId} retrieved (status ${retStatus})."
    else
      fail "Retrieve" "The x509 field is not a valid certificate (saved as ${crtPath})."; crtPath=""
    fi
  fi
fi

# ==========================================================================
section "9. Issued certificate"
# ==========================================================================
if [[ -z "$crtPath" ]]; then
  skip "Issued" "Skipped (no certificate)."
else
  certSummary "$crtPath"
  isTrue "$showRawOutput" && { echo "     full dump:"; openssl x509 -in "$crtPath" -noout -text | raw; }
  checkExpiry "$crtPath" "Issued" "Issued cert"
  tmpl=$(openssl x509 -in "$crtPath" -noout -text | awk '/1\.3\.6\.1\.4\.1\.311\.21\.7|1\.3\.6\.1\.4\.1\.311\.20\.2|Certificate Template/{f=1;print;next} f&&/^ {12}/{print;next} f{exit}')
  [[ -n "$tmpl" ]] && { info "Template extension:"; printf '%s\n' "$tmpl" | raw; }
  case $(certField "$crtPath" subject) in
    *"$subject"*) pass "Issued" "Subject contains the requested CN." ;;
    *) warn "Issued" "Subject is not the requested /CN=${subject}."
       hint "The template probably builds the subject from AD. To use the subject from the request: template > Subject Name > 'Supply in the request'." ;;
  esac
  issuerCn=$(certField "$crtPath" issuer | tr ',/' '\n\n' | sed -n 's/^ *CN *= *//p' | head -1)
  [[ -n "$issuerCn" && "$issuerCn" != "$adcsCaInstanceName" ]] && info "Issuer CN '${issuerCn}' differs from adcsCaInstanceName '${adcsCaInstanceName}' (can be normal)."
  if [[ -n "${keyPath:-}" && -f "${keyPath:-}" ]]; then
    a=$(openssl x509 -in "$crtPath" -noout -pubkey | openssl sha256 | sed 's/^.*= *//')
    b=$(openssl pkey -in "$keyPath" -pubout 2>/dev/null | openssl sha256 | sed 's/^.*= *//')
    if [[ "$a" == "$b" ]]; then pass "Issued" "Public key matches the test key: the cert belongs to our CSR."
    else fail "Issued" "Public key does NOT match our test key: the Connector returned a different request's certificate."; fi
  fi
  cdp=$(certExt "$crtPath" 'CRL Distribution Points' | sed -n 's/.*URI://p')
  aia=$(certExt "$crtPath" 'Authority Information Access' | sed -n 's/.*URI://p')
  [[ -n "$cdp" ]] && { info "CRL distribution points:"; printf '%s\n' "$cdp" | raw; }
  [[ -n "$aia" ]] && { info "Authority info access:";   printf '%s\n' "$aia" | raw; }
  if [[ -n "$cdp$aia" ]] && ! printf '%s\n' "$cdp" "$aia" | grep -qi '^http'; then
    warn "Issued" "No http:// CRL/AIA URL (only ldap:// or file://). Devices off the domain network usually cannot check revocation or fetch the CA chain."
  fi
  if [[ -n "$issuingCaCertFile" ]]; then
    caPem="${workDir}/issuing-ca.pem"
    { openssl x509 -inform der -in "$issuingCaCertFile" 2>/dev/null || cat "$issuingCaCertFile"; } > "$caPem"
    if openssl verify -CAfile "$caPem" "$crtPath" > "${workDir}/verify-issued.txt" 2>&1; then
      pass "Issued" "Chain verifies against ${issuingCaCertFile}."
    else
      fail "Issued" "Chain does not verify against ${issuingCaCertFile}."; rawFile "${workDir}/verify-issued.txt"
    fi
  else
    info "Set issuingCaCertFile to also verify the chain."
  fi

  if isTrue "$createP12" && [[ -n "${keyPath:-}" && -f "${keyPath:-}" ]]; then
    sub "Bundling test key + issued cert into a .p12"
    if [[ -z "$newP12Password" ]]; then newP12Password=$(openssl rand -base64 18); info "Generated .p12 password: ${newP12Password}"; fi
    p12Path="${workDir}/issued-${subjSafe}.p12"
    # OpenSSL 3 defaults (AES-256, SHA-256 MAC) do not import on some macOS versions; use 3DES/SHA-1.
    compat=(); case "$(openssl version)" in OpenSSL\ 3*) compat=(-certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1) ;; esac
    if pw "$newP12Password" | openssl pkcs12 -export -inkey "$keyPath" -in "$crtPath" -name "$subject" \
         ${compat[@]+"${compat[@]}"} -passout stdin -out "$p12Path" 2>"${workDir}/p12.err"; then
      pass "Issued" "Test identity written: ${p12Path} (no CA chain included)."
    else
      fail "Issued" "Could not build the .p12."; rawFile "${workDir}/p12.err"
    fi
  fi
fi

# ==========================================================================
section "SUMMARY"
# ==========================================================================
printf '  %-5s %-11s %s\n' "" "Area" "Result"
i=0
while (( i < ${#results[@]} )); do
  IFS='|' read -r st area msg <<<"${results[$i]}"
  printf '  %-5s %-11s %s\n' "$st" "$area" "$msg"
  i=$((i + 1))
done
echo
echo "  PASS ${passCount}   WARN ${warnCount}   FAIL ${failCount}   SKIP ${skipCount}"
echo
if (( failCount > 0 )); then
  echo "  FIRST FAILURE -> ${firstFail}"
  echo "  (Later failures are often consequences of this one.)"
elif (( warnCount > 0 )); then
  echo "  No failures, but review the warnings."
else
  echo "  Everything passed: the Connector, IIS and CA work end to end from this machine."
  echo "  If Jamf Pro still fails, compare its configuration (host, port, uploaded certs,"
  echo "  CA name, template) with this script's settings, and its network path to the Connector."
fi
echo
echo "  All raw artifacts (curl -v traces, headers, bodies, s_client output, CSR, certs):"
echo "    ${workDir}"
echo "  Full log: ${logFile}  (contains no passwords)"
[[ -f "${keyPath:-/nonexistent}" ]] && echo "  Note: ${keyPath} is the unencrypted TEST key (not the Connector's). Delete the folder when done."
hr
openFolder "$workDir"

if (( failCount > 0 )); then exit 1; elif (( warnCount > 0 )); then exit 2; else exit 0; fi

# ==========================================================================
# REFERENCE: responses seen from the Connector (from the original script)
#
# Auto-issue:   {"request-status":{"status":"CR_DISP_ISSUED","message":"Certificate issued"},"request-id":95}
# Pending:      {"request-status":{"status":"CR_DISP_UNDER_SUBMISSION","message":"Request taken under submission"},"request-id":90}
# Denied:       {"request-status":{"status":"CR_DISP_DENIED","message":"Request denied"},"x509":null}
# No CA perms:  {"request-status":{"status":"INTERNAL_ERROR","message":"System.Runtime.InteropServices.COMException -
#                CCertRequest::Submit: The permissions on this certification authority do not allow the current user
#                to enroll for certificates. 0x80094011 (-2146877423 CERTSRV_E_ENROLL_DENIED)"},"request-id":0}
# Retrieved:    {"request-status":{...,"status":"CR_DISP_ISSUED"},"x509":"MIID...\r\n...\r\n"}
# IIS app pool down: HTML "Service Unavailable ... HTTP Error 503. The service is unavailable."
#
# Seen in certsrv Failed Requests: "The revocation function was unable to check revocation because the
# revocation server was offline." Restarting the CA service (certsrv > right-click CA) fixed it once.
# ==========================================================================