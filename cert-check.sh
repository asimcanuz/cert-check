#!/bin/sh
# Checks whether a site's certificate chain is trusted by the root stores of different Android and
# iOS versions. Same checks as cert-check.ps1, for macOS and Linux without PowerShell.
# Needs only standard tools and openssl; the LibreSSL that comes with macOS is enough.

usage() {
    cat <<'EOF'
Usage: ./cert-check.sh URL [android|ios] [--android 9,13] [--ios 15,17] [--certificate FILE]

  ./cert-check.sh https://example.com                 Android and iOS
  ./cert-check.sh https://example.com ios             only iOS
  ./cert-check.sh https://example.com --android 9,13  only these versions
  ./cert-check.sh https://example.com --certificate fullchain.pem
      Checks a chain from a file, for example before it is uploaded. If the file has only CA
      certificates, the server certificate is taken from the site.

Exit codes: 0 = trusted everywhere, 1 = at least one version fails, 2 = the check could not run.
OPENSSL=/path/to/openssl selects another openssl.
EOF
}

fail() { printf '%sERROR: %s%s\n' "$red" "$1" "$off" >&2; exit 2; }

if [ -t 1 ]; then red=$(printf '\033[31m') green=$(printf '\033[32m') yellow=$(printf '\033[33m') off=$(printf '\033[0m')
else red='' green='' yellow='' off=''; fi

openssl=${OPENSSL:-openssl}
roots=$(cd "$(dirname "$0")" && pwd)/roots
url='' only='' android='' ios=''
tmp=$(mktemp -d "${TMPDIR:-/tmp}/cert-check.XXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT
trap 'exit 2' HUP INT TERM
mkdir "$tmp/none"
: > "$tmp/files"

while [ $# -gt 0 ]; do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --android|-Android|--ios|-iOS|--certificate|-Certificate)
            [ $# -ge 2 ] || fail "$1 needs a value"
            case $1 in
                --android|-Android) android=$2 ;;
                --ios|-iOS) ios=$2 ;;
                *) [ -f "$2" ] || fail "Certificate file not found: $2"; printf '%s\n' "$2" >> "$tmp/files" ;;
            esac
            shift ;;
        [Aa]ndroid) only=android ;;
        ios|iOS|IOS) only=ios ;;
        -*) usage >&2; fail "Unknown option: $1" ;;
        *) [ -z "$url" ] || fail "Unexpected argument: $1"; url=$1 ;;
    esac
    shift
done
[ -n "$url" ] || { usage >&2; exit 2; }
command -v "$openssl" >/dev/null 2>&1 || fail 'openssl not found'
if { [ "$only" = ios ] && [ -n "$android" ]; } || { [ "$only" = android ] && [ -n "$ios" ]; }; then
    fail "'$only' was chosen, but versions of the other system were given"
fi

# --- address
case $url in
    [Hh][Tt][Tt][Pp][Ss]://*) peer=${url#*://} ;;
    *://*) fail "Only https is supported: $url" ;;
    *) peer=$url ;;
esac
peer=${peer%%[/?#]*}
peer=$(printf '%s' "${peer##*@}" | tr '[:upper:]' '[:lower:]')
case $peer in *:*) host=${peer%:*} port=${peer##*:} ;; *) host=$peer port=443 ;; esac
case $host in ''|-*|*[!a-z0-9.-]*) fail "Invalid URL (IPv6 addresses are not supported): $url" ;; esac
case $port in ''|*[!0-9]*) fail "Invalid port: $url" ;; esac

# --- helpers
# Writes every certificate of stdin to $1-1.pem, $1-2.pem ...; private keys and other text are ignored.
split_pem() {
    tr -d '\r' | awk -v out="$1" '
        /-----BEGIN CERTIFICATE-----/ { n++; file = out "-" n ".pem"; on = 1 }
        on { print > file }
        /-----END CERTIFICATE-----/ { if (on) close(file); on = 0 }'
}

# subject= and issuer= lines of all certificates in a file, in the same format for any file.
names() {
    "$openssl" crl2pkcs7 -nocrl -certfile "$1" | "$openssl" pkcs7 -print_certs -noout |
        sed -n -e 's/^subject= */subject=/p' -e 's/^issuer= */issuer=/p'
}
subject_of() { sed -n 's/^subject=//p' "$1.names"; }
issuer_of() { sed -n 's/^issuer=//p' "$1.names"; }
short() {
    case $1 in
        *CN=*|*CN\ =*) printf '%s\n' "$1" | sed -e 's/.*CN *= *//' -e 's/[,/] *emailAddress *=.*//' ;;
        *OU=*|*OU\ =*) printf '%s\n' "$1" | sed 's/.*OU *= *//' ;;
        *) printf '%s\n' "$1" ;;
    esac
}
is_ca() { grep -q 'CA:TRUE' "$1.text"; }

# "Jun 19 23:59:59 2027 GMT" on stdin -> "yyyy-mm-dd seconds", without the date command, which differs per system.
read_date() {
    awk '{ m = (index("JanFebMarAprMayJunJulAugSepOctNovDec", $1) + 2) / 3; y = $4; split($3, t, ":")
        a = int((14 - m) / 12); yy = y + 4800 - a; mm = m + 12 * a - 3
        days = $2 + int((153 * mm + 2) / 5) + 365 * yy + int(yy / 4) - int(yy / 100) + int(yy / 400) - 32045
        printf "%04d-%02d-%02d %.0f\n", y, m, $2, (days - 2440588) * 86400 + t[1] * 3600 + t[2] * 60 + t[3] }'
}
date_of() { "$openssl" x509 -in "$1" -noout "-$2" | sed 's/^[^=]*=//' | read_date; }

from_server() {
    case $host in *[!0-9.]*) set -- -servername "$host" ;; *) set -- ;; esac
    "$openssl" s_client -connect "$host:$port" "$@" -showcerts </dev/null >"$tmp/handshake" 2>"$tmp/handshake.err" &
    pid=$! waited=0
    while kill -0 $pid 2>/dev/null; do
        [ $waited -lt 15 ] || { kill $pid 2>/dev/null; break; }
        sleep 1; waited=$((waited + 1))
    done
    wait $pid 2>/dev/null
    split_pem "$tmp/server" < "$tmp/handshake"
    [ -f "$tmp/server-1.pem" ] && return
    reason=$(grep -ioE 'name or service not known|nodename nor servname[^:]*|name does not resolve|connection refused|no route to host|network is unreachable|handshake failure' "$tmp/handshake.err" | head -n 1)
    [ -n "$reason" ] || reason=$(grep -iE 'errno|error' "$tmp/handshake.err" | head -n 1)
    fail "$host:$port sent no certificate: ${reason:-no answer}"
}

# --- certificates
if [ -s "$tmp/files" ]; then
    source='file'
    while IFS= read -r f; do
        if grep -q -e '-----BEGIN CERTIFICATE-----' "$f"; then cat "$f"
        else "$openssl" x509 -inform DER -in "$f" 2>/dev/null || fail "No PEM or DER certificate in $f"; fi
        echo
    done < "$tmp/files" > "$tmp/all" || exit 2
    split_pem "$tmp/chain" < "$tmp/all"
else
    source='sent by the server'
    from_server
    for f in "$tmp"/server-*.pem; do mv "$f" "$tmp/chain-${f##*-}"; done
fi

describe() {
    "$openssl" x509 -in "$1" -noout -text > "$1.text" 2>/dev/null || fail 'A certificate could not be read'
    names "$1" > "$1.names"
}
count=0 leaf=''
while [ -f "$tmp/chain-$((count + 1)).pem" ]; do
    count=$((count + 1)); f=$tmp/chain-$count.pem
    describe "$f"
    [ -n "$leaf" ] || is_ca "$f" || leaf=$f
done
if [ -z "$leaf" ] && [ "$source" = file ]; then
    from_server
    leaf=$tmp/server-1.pem
    describe "$leaf"
    count=$((count + 1))
    source='server certificate from the site + CA certificates from the file'
fi
[ -n "$leaf" ] || leaf=$tmp/chain-1.pem

: > "$tmp/others.pem"
: > "$tmp/others"
i=1
while [ -f "$tmp/chain-$i.pem" ]; do
    f=$tmp/chain-$i.pem i=$((i + 1))
    [ "$f" = "$leaf" ] || { cat "$f" >> "$tmp/others.pem"; printf '%s\n' "$f" >> "$tmp/others"; }
done

printf '\n%s:%s - %s certificate(s), %s\n' "$host" "$port" "$count" "$source"
n=0
{ printf '%s\n' "$leaf"; cat "$tmp/others"; } > "$tmp/order"
while IFS= read -r f; do
    n=$((n + 1)); end=$(date_of "$f" enddate)
    printf '  %s. %s\n     issued by %s, expires %s UTC\n' $n "$(short "$(subject_of "$f")")" "$(short "$(issuer_of "$f")")" "${end% *}"
done < "$tmp/order"
echo

# --- versions to check: every list in roots, so new versions need no change here
versions() { ls "$roots" | sed -n "s/^$1-\(.*\)\.pem\$/\1/p" | sed '/latest/d' | sort -n; [ ! -f "$roots/$1-latest.pem" ] || echo latest; }
if [ -z "$android$ios" ]; then
    [ "$only" = ios ] || android=all
    [ "$only" = android ] || ios=all
fi
: > "$tmp/stores"
add_stores() { # system, label, chosen versions
    versions "$1" > "$tmp/available"
    if [ "$3" = all ]; then cp "$tmp/available" "$tmp/chosen"
    else
        : > "$tmp/chosen"
        for v in $(printf '%s' "$3" | tr ',' ' '); do
            # Apple publishes a new list for some minor versions too: 17 selects 17 and 17.4.
            awk -v v="$v" '$0 == v || index($0, v ".") == 1 { print; found = 1 } END { exit !found }' "$tmp/available" >> "$tmp/chosen" ||
                fail "roots/$1-$v.pem is missing. Create it with: python3 update-$1-roots.py"
        done
    fi
    [ -s "$tmp/chosen" ] || fail "No $2 root lists. Create them with: python3 update-$1-roots.py"
    while IFS= read -r v; do printf '%s|%s\n' "$2 $v" "$roots/$1-$v.pem"; done < "$tmp/chosen" >> "$tmp/stores"
}
[ -z "$android" ] || add_stores android Android "$android"
[ -z "$ios" ] || add_stores ios iOS "$ios"

# --- checks
# Done here because LibreSSL's verify command cannot check the name.
name_matches() {
    case $host in *[!0-9.]*) type=DNS ;; *) type='IP Address' ;; esac
    grep -A 1 'X509v3 Subject Alternative Name' "$leaf.text" | tail -n 1 | tr ',' '\n' |
        sed -n "s/^ *$type://p" | tr '[:upper:]' '[:lower:]' > "$tmp/san"
    while IFS= read -r name; do
        [ "$name" = "$host" ] && return 0
        # A wildcard stands for exactly one label.
        case $name in '*.'*.*) case $host in *.*) [ "${host#*.}" = "${name#??}" ] && [ "$type" = DNS ] && return 0 ;; esac ;; esac
    done < "$tmp/san"
    return 1
}

# The trusted root the chain ends at: follow the issuers until one is in the list.
find_root() {
    names "$1" | sed -n 's/^subject=//p' > "$tmp/trusted"
    current=$leaf step=0
    while [ $step -le "$count" ]; do
        issuer=$(issuer_of "$current") step=$((step + 1))
        if grep -Fxq -e "$issuer" "$tmp/trusted"; then short "$issuer"; return; fi
        next=''
        while IFS= read -r f; do [ "$(subject_of "$f")" = "$issuer" ] && { next=$f; break; }; done < "$tmp/others"
        [ -n "$next" ] || break
        current=$next
    done
    echo '?'
}

ok() { printf '%s  %-11s OK      %s%s\n' "$green" "$1" "$2" "$off"; }
bad() { printf '%s  %-11s FAILED  %s%s\n' "$red" "$1" "$2" "$off"; failed="$failed${failed:+, }$1"; }

failed=''
matches=yes; name_matches || matches=no
while IFS='|' read -r label store; do
    set -- -CAfile "$store" -CApath "$tmp/none" -purpose sslserver
    [ ! -s "$tmp/others.pem" ] || set -- "$@" -untrusted "$tmp/others.pem"
    # The computer's own roots must not count.
    out=$(SSL_CERT_FILE=/dev/null SSL_CERT_DIR=$tmp/none "$openssl" verify "$@" "$leaf" 2>&1)
    # LibreSSL can print OK after an error such as an expired certificate, so both are looked at.
    reason=$(printf '%s\n' "$out" | sed -n 's/.*error [0-9]* at [0-9]* depth lookup: *//p' | head -n 1)
    if [ -n "$reason" ]; then bad "$label" "$reason"
    elif ! printf '%s\n' "$out" | grep -q ': OK$'; then bad "$label" "$(printf '%s\n' "$out" | head -n 1)"
    elif [ $matches = no ]; then bad "$label" 'hostname mismatch'
    else ok "$label" "root: $(find_root "$store")"; fi
done < "$tmp/stores"

end=$(date_of "$leaf" enddate) end=${end#* }
if [ -n "$ios" ]; then
    # Apple's own rules for TLS server certificates: support.apple.com/103769 and 102028.
    start=$(date_of "$leaf" startdate) start=${start#* }
    problems=''
    problem() { problems="$problems${problems:+; }$1"; }
    if grep -q 'Public Key Algorithm: rsaEncryption' "$leaf.text"; then
        bits=$(sed -n 's/.*Public-Key: (\([0-9]*\) bit.*/\1/p' "$leaf.text" | head -n 1)
        [ "${bits:-0}" -ge 2048 ] || problem "RSA key is $bits bits, at least 2048 needed"
    fi
    signature=$(sed -n 's/.*Signature Algorithm: *//p' "$leaf.text" | head -n 1)
    case $signature in *[Ss][Hh][Aa]1*|*[Mm][Dd]5*) problem "weak signature $signature" ;; esac
    grep -q 'X509v3 Subject Alternative Name' "$leaf.text" || problem 'no Subject Alternative Name'
    if [ "$start" -ge 1561939200 ]; then # 2019-07-01
        grep -q 'TLS Web Server Authentication' "$leaf.text" || problem 'not marked for TLS server use'
        max=825; [ "$start" -lt 1598918400 ] || max=398 # 2020-09-01
        [ $((end - start)) -le $((max * 86400)) ] || problem "valid for $(((end - start + 43200) / 86400)) days, at most $max allowed"
    fi
    if [ -n "$problems" ]; then bad 'iOS rules' "$problems"
    else ok 'iOS rules' 'key, signature, name, usage and lifetime'; fi
    grep -qE 'CT Precertificate SCTs|1\.3\.6\.1\.4\.1\.11129\.2\.4\.2' "$leaf.text" ||
        printf '%s  WARNING: no Certificate Transparency record in the certificate; iOS needs one unless the server sends it another way%s\n' "$yellow" "$off"
fi

echo
left=$(((end - $(date +%s)) / 86400))
[ $left -ge 30 ] || printf '%sWARNING: the server certificate expires in %s day(s)%s\n' "$yellow" "$left" "$off"
if [ -n "$failed" ]; then printf '%sRESULT: FAILED on %s%s\n' "$red" "$failed" "$off"; exit 1; fi
printf '%sRESULT: trusted on all checked versions%s\n' "$green" "$off"
