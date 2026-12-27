#!/usr/bin/env bash
#
# Host smoke check for the MIMEFence port-25 Milter.
#
# Run this as root on the mail host after installing MIMEFence. It sends a
# DKIM-signed test message through port 25, waits for Dovecot delivery, and
# checks the delivered message plus the surrounding Postfix, OpenDKIM,
# OpenDMARC, Amavis and Dovecot path. It does not change Postfix
# configuration and does not deploy MIMEFence.
#
# Required environment:
#   RECIPIENT   mailbox recipient, e.g. user@example.com
#   MAILBOX_DIR directory to scan for delivered mail, e.g.
#               /var/vmail/vmail1/example.com/user/Maildir/new
#
# Useful environment:
#   SUBJECT       subject of the test message (default: MIMEFence signed smoke test)
#   MESSAGE_FILE  inspect this delivered message instead of sending/waiting
#   BASELINE_EML  original signed message, used for ARC/header comparison
#   TIMEOUT       seconds to wait for delivery (default: 120)
#   FAIL_OPEN     set to 1 for the fail-open check: stop MIMEFence, send mail
#                 while it is stopped, verify delivery, restart it on exit.
#                 In this mode the Milter headers are not expected.
#   SEND_MAIL     set to 0 to skip sending and only inspect (default: 1)
#   DKIM_KEY      path to a DKIM private key (auto-discovered if unset)
#   DKIM_SELECTOR DKIM selector (default: discovered or "dkim")
#   DKIM_DOMAIN   signing domain (default: key file name)
#   SMTP_HOST     host to send through (default: 127.0.0.1)
#   SMTP_PORT     port to send through (default: 25)
#   SENDER        envelope/header From (default: mimefence-smoke@<domain>)
#   SOCKET        Milter socket path
#   SERVICE       systemd service name
#
# Example:
#   RECIPIENT=user@example.com \
#   MAILBOX_DIR=/var/vmail/vmail1/example.com/user/Maildir/new \
#   SUBJECT='MIMEFence signed smoke test' \
#   ./docs/smoke-signed-mail.sh

set -euo pipefail

RECIPIENT="${RECIPIENT:?set RECIPIENT to the test recipient}"
MAILBOX_DIR="${MAILBOX_DIR:-}"
MESSAGE_FILE="${MESSAGE_FILE:-}"
SUBJECT="${SUBJECT:-MIMEFence signed smoke test}"
BASELINE_EML="${BASELINE_EML:-}"
TIMEOUT="${TIMEOUT:-120}"
FAIL_OPEN="${FAIL_OPEN:-0}"
SEND_MAIL="${SEND_MAIL:-1}"
if [ "$FAIL_OPEN" = "1" ] && [ "$SEND_MAIL" != "1" ]; then
    echo "FAIL: FAIL_OPEN=1 requires SEND_MAIL=1" >&2
    exit 1
fi
SOCKET="${SOCKET:-/var/spool/postfix/mimefence/mimefence.sock}"
SERVICE="${SERVICE:-mimefence-milter.service}"
DKIM_KEY="${DKIM_KEY:-}"
DKIM_SELECTOR="${DKIM_SELECTOR:-}"
DKIM_DOMAIN="${DKIM_DOMAIN:-}"
SMTP_HOST="${SMTP_HOST:-127.0.0.1}"
SMTP_PORT="${SMTP_PORT:-25}"
SENDER="${SENDER:-}"
RUN_ID="${RUN_ID:-$(date +%s)-$$}"
TEST_SUBJECT="${SUBJECT} [run ${RUN_ID}]"
SIGNED=0

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

note() {
    printf '%s\n' "$*"
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

header_count() {
    local file=$1
    local name=$2
    grep -Eic "^${name}:" "$file" || true
}

header_value() {
    local file=$1
    local name=$2
    grep -Eim1 "^${name}:" "$file" | sed -E "s/^${name}:[[:space:]]*//I" | tr -d '\r'
}

find_message() {
    local dir=$1
    local subject=$2
    local newest=""
    local newest_time=0
    local candidate

    for candidate in "$dir"/*; do
        [ -f "$candidate" ] || continue
        grep -Fq "Subject: $subject" "$candidate" 2>/dev/null || continue
        local mtime
        mtime=$(stat -c %Y "$candidate" 2>/dev/null || stat -f %m "$candidate")
        if [ "$mtime" -gt "$newest_time" ]; then
            newest_time=$mtime
            newest=$candidate
        fi
    done

    [ -n "$newest" ] || return 1
    printf '%s\n' "$newest"
}

wait_for_message() {
    local dir=$1
    local subject=$2
    local timeout=$3
    local waited=0

    while [ "$waited" -lt "$timeout" ]; do
        if message=$(find_message "$dir" "$subject"); then
            printf '%s\n' "$message"
            return 0
        fi
        sleep 2
        waited=$((waited + 2))
    done
    return 1
}

# Fail-open mode: stop the Milter now and arrange a restart on exit.
if [ "$FAIL_OPEN" = "1" ]; then
    command -v systemctl >/dev/null 2>&1 || fail "systemctl not available for fail-open check"
    [ -n "$MAILBOX_DIR" ] || fail "FAIL_OPEN=1 needs MAILBOX_DIR to verify delivery"
    [ -z "$MESSAGE_FILE" ] || fail "FAIL_OPEN=1 cannot be used with MESSAGE_FILE"
    systemctl stop "$SERVICE"
    trap 'systemctl start "$SERVICE" || true' EXIT
    note "Milter stopped for fail-open check; will restart on exit"
fi

# Discover a DKIM key if not provided.
if [ -z "$DKIM_KEY" ]; then
    for f in /var/lib/dkim/*.pem; do
        if [ -f "$f" ]; then
            DKIM_KEY="$f"
            break
        fi
    done
fi

if [ -n "$DKIM_KEY" ]; then
    if [ -z "$DKIM_DOMAIN" ]; then
        DKIM_DOMAIN="$(basename "$DKIM_KEY" .pem)"
    fi
    if [ -z "$DKIM_SELECTOR" ]; then
        sel=$(grep -rhoE "dkim_key[^)]*\)" /etc/amavis /etc/amavis/conf.d 2>/dev/null | head -n1 | grep -oE "'[^']*'" | sed -n '2p' | tr -d "'" || true)
        if [ -n "$sel" ]; then
            DKIM_SELECTOR="$sel"
        else
            DKIM_SELECTOR="dkim"
        fi
    fi
fi

if [ -z "$SENDER" ]; then
    if [ -n "$DKIM_DOMAIN" ]; then
        SENDER="mimefence-smoke@${DKIM_DOMAIN}"
    else
        SENDER="mimefence-smoke@localhost"
    fi
fi

make_test_message() {
    local subject=$1
    local out=$2
    local date
    date=$(date -R)
    local msgid="<mimefence-smoke-${RUN_ID}@${DKIM_DOMAIN:-localhost}>"
    cat > "$out" <<EOF
From: ${SENDER}
To: ${RECIPIENT}
Subject: ${subject}
Date: ${date}
Message-ID: ${msgid}
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

This is an automated MIMEFence smoke-test message.
RUN_ID=${RUN_ID}
EOF
}

# Sign a message. Returns 0 on success, 2 if no signer was available (unsigned).
sign_message() {
    local in=$1
    local out=$2
    if [ -n "$DKIM_KEY" ] && command -v opendkim-testmsg >/dev/null 2>&1; then
        if opendkim-testmsg -d "$DKIM_DOMAIN" -s "$DKIM_SELECTOR" -k "$DKIM_KEY" < "$in" > "$out" 2>"${out}.err"; then
            return 0
        fi
        cat "${out}.err" >&2 || true
        return 1
    fi
    if [ -n "$DKIM_KEY" ] && command -v dkimsign >/dev/null 2>&1; then
        if dkimsign -k "$DKIM_KEY" -s "$DKIM_SELECTOR" -d "$DKIM_DOMAIN" < "$in" > "$out"; then
            return 0
        fi
        return 1
    fi
    cp "$in" "$out"
    return 2
}

send_message() {
    local msgfile=$1
    if command -v swaks >/dev/null 2>&1; then
        if swaks --to "$RECIPIENT" --from "$SENDER" --server "$SMTP_HOST" --port "$SMTP_PORT" \
            --data "@$msgfile" --timeout 30; then
            return 0
        fi
        return 1
    fi
    if python3 - "$SMTP_HOST" "$SMTP_PORT" "$SENDER" "$RECIPIENT" "$msgfile" <<'PY'
import sys
import smtplib

host, port, sender, recip, path = sys.argv[1:]
with open(path, encoding="utf-8") as f:
    data = f.read()
with smtplib.SMTP(host, int(port), timeout=30) as smtp:
    smtp.ehlo()
    try:
        smtp.starttls()
        smtp.ehlo()
    except Exception:
        pass
    smtp.sendmail(sender, [recip], data)
PY
    then
        return 0
    fi
    return 1
}

send_signed_message() {
    local subject=$1
    local tmpdir
    tmpdir=$(mktemp -d)
    local raw="$tmpdir/raw.eml"
    local signed="$tmpdir/signed.eml"
    make_test_message "$subject" "$raw"
    local sign_rc=0
    SIGNED=0
    sign_message "$raw" "$signed" || sign_rc=$?
    if [ "$sign_rc" -eq 2 ]; then
        note "WARNING: no DKIM signer available; sending unsigned message"
    elif [ "$sign_rc" -ne 0 ]; then
        rm -rf "$tmpdir"
        return 1
    else
        SIGNED=1
    fi
    local to_send="$signed"
    [ -s "$signed" ] || to_send="$raw"
    local rc=0
    send_message "$to_send" || rc=$?
    rm -rf "$tmpdir"
    return $rc
}

require_cmd grep
require_cmd stat

# --- Inspect or send -------------------------------------------------------

if [ -n "$MESSAGE_FILE" ]; then
    [ -f "$MESSAGE_FILE" ] || fail "MESSAGE_FILE not found: $MESSAGE_FILE"
    message=$MESSAGE_FILE
elif [ -n "$MAILBOX_DIR" ]; then
    [ -d "$MAILBOX_DIR" ] || fail "MAILBOX_DIR not found: $MAILBOX_DIR"
    if [ "$SEND_MAIL" = "1" ]; then
        note "Sending signed test mail (subject: $TEST_SUBJECT)"
        if ! send_signed_message "$TEST_SUBJECT"; then
            fail "failed to send signed test mail"
        fi
        note "Waiting up to ${TIMEOUT}s for a delivered message with subject: $TEST_SUBJECT"
        if ! message=$(wait_for_message "$MAILBOX_DIR" "$TEST_SUBJECT" "$TIMEOUT"); then
            fail "no delivered message found in $MAILBOX_DIR"
        fi
    else
        note "Waiting up to ${TIMEOUT}s for a delivered message with subject: $TEST_SUBJECT"
        if ! message=$(wait_for_message "$MAILBOX_DIR" "$TEST_SUBJECT" "$TIMEOUT"); then
            fail "no delivered message found in $MAILBOX_DIR"
        fi
    fi
else
    fail "set MESSAGE_FILE or MAILBOX_DIR"
fi

note "Inspecting delivered message: $message"

# Fail-open mode: reduced checks (no Milter headers), then exit.
if [ "$FAIL_OPEN" = "1" ]; then
    note "Running fail-open reduced checks (Milter stopped)"
    if [ "$(header_count "$message" 'X-MIMEFence-Version')" -gt 0 ]; then
        note "WARNING: Milter headers present although Milter was stopped"
    else
        note "Milter headers absent, as expected with Milter stopped"
    fi
    if [ "$(header_count "$message" 'DKIM-Signature')" -ge 1 ]; then
        note "DKIM-Signature present: yes"
    elif [ "$SIGNED" = "1" ]; then
        fail "DKIM-Signature missing after fail-open delivery"
    else
        note "WARNING: no DKIM-Signature header present"
    fi
    if grep -Eiq 'dkim=(pass|ok)' "$message"; then
        note "DKIM verification result: pass"
    elif [ "$SIGNED" = "1" ]; then
        fail "signed test mail has no dkim=pass result in Authentication-Results"
    else
        note "WARNING: DKIM-Signature present but no dkim=pass found in Authentication-Results"
    fi
    arc_seals=$(header_count "$message" 'ARC-Seal')
    if [ "$arc_seals" -gt 0 ]; then
        arc_result=$(grep -Eoi 'arc=(pass|fail|none|neutral|temperror|permerror)[^;]*' "$message" | head -n1 || true)
        if [ -n "$arc_result" ]; then
            note "ARC verification result: $arc_result"
        else
            note "WARNING: ARC headers present but no arc= result found"
        fi
    else
        note "ARC headers present: none (no ARC signer on this host, as expected)"
    fi
    if grep -Eiq '^X-Virus-Scanned:' "$message"; then
        note "Amavis header found: X-Virus-Scanned"
    elif grep -Eiq '^X-Spam-Status:' "$message"; then
        note "Amavis header found: X-Spam-Status"
    else
        note "WARNING: no Amavis header found"
    fi
    if [ -n "$MAILBOX_DIR" ]; then
        note "Dovecot delivery confirmed by message presence in $MAILBOX_DIR"
    fi
    if [ -n "$BASELINE_EML" ]; then
        for prefix in 'ARC-Seal' 'ARC-Message-Signature' 'ARC-Authentication-Results'; do
            before=$(header_count "$BASELINE_EML" "$prefix")
            after=$(header_count "$message" "$prefix")
            [ "$before" -eq "$after" ] || fail "$prefix count changed: $before -> $after"
        done
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl start "$SERVICE"
        trap - EXIT
        if systemctl is-active --quiet "$SERVICE"; then
            note "Milter restarted successfully after fail-open check"
        else
            fail "Milter did not restart after fail-open check"
        fi
    fi
    note "Fail-open check passed: delivery succeeded while Milter stopped"
    exit 0
fi

# --- Required MIMEFence shadow headers -------------------------------------

[ "$(header_count "$message" 'X-MIMEFence-Version')" -eq 1 ] || fail "expected exactly one X-MIMEFence-Version header"
[ "$(header_value "$message" 'X-MIMEFence-Version')" = "1" ] || fail "X-MIMEFence-Version must be 1"
[ "$(header_count "$message" 'X-MIMEFence-Mode')" -eq 1 ] || fail "expected exactly one X-MIMEFence-Mode header"
[ "$(header_value "$message" 'X-MIMEFence-Mode')" = "shadow" ] || fail "X-MIMEFence-Mode must be shadow"
[ "$(header_count "$message" 'X-MIMEFence-Status')" -eq 1 ] || fail "expected exactly one X-MIMEFence-Status header"
status=$(header_value "$message" 'X-MIMEFence-Status')
case "$status" in
    clean|suspicious|unavailable) ;;
    *) fail "invalid X-MIMEFence-Status: $status" ;;
esac
[ "$(header_count "$message" 'X-MIMEFence-Findings')" -eq 1 ] || fail "expected exactly one X-MIMEFence-Findings header"
findings=$(header_value "$message" 'X-MIMEFence-Findings')
[[ "$findings" =~ ^[0-9]+$ ]] || fail "X-MIMEFence-Findings must be a number"

if [ "$findings" -gt 0 ]; then
    if [ "$(header_count "$message" 'X-MIMEFence-Rules')" -gt 0 ]; then
        rules=$(header_value "$message" 'X-MIMEFence-Rules')
        [ "${#rules}" -le 200 ] || fail "X-MIMEFence-Rules is longer than 200 characters"
        printf '%s' "$rules" | LC_ALL=C grep -Eq '^[A-Za-z0-9,_-]*$' || fail "X-MIMEFence-Rules contains non-ASCII or invalid characters"
    fi
fi

# --- DKIM verification -----------------------------------------------------

if [ "$(header_count "$message" 'DKIM-Signature')" -ge 1 ]; then
    note "DKIM-Signature present: yes"
elif [ "$SIGNED" = "1" ]; then
    fail "DKIM-Signature header is missing after delivery"
else
    note "WARNING: no DKIM-Signature header present"
fi

if grep -Eiq 'dkim=(pass|ok)' "$message"; then
    note "DKIM verification result: pass"
else
    if [ "$SIGNED" = "1" ]; then
        fail "signed test mail has no dkim=pass result in Authentication-Results"
    else
        note "WARNING: DKIM-Signature present but no dkim=pass found in Authentication-Results"
    fi
fi

# --- ARC headers unchanged -------------------------------------------------

if [ -n "$BASELINE_EML" ]; then
    [ -f "$BASELINE_EML" ] || fail "BASELINE_EML not found: $BASELINE_EML"
    for prefix in 'ARC-Seal' 'ARC-Message-Signature' 'ARC-Authentication-Results'; do
        before=$(header_count "$BASELINE_EML" "$prefix")
        after=$(header_count "$message" "$prefix")
        [ "$before" -eq "$after" ] || fail "$prefix count changed: $before -> $after"
    done
fi

arc_seals=$(header_count "$message" 'ARC-Seal')
if [ "$arc_seals" -gt 0 ]; then
    arc_result=$(grep -Eoi 'arc=(pass|fail|none|neutral|temperror|permerror)[^;]*' "$message" | head -n1 || true)
    if [ -n "$arc_result" ]; then
        note "ARC verification result: $arc_result"
    else
        note "WARNING: ARC headers present but no arc= result found"
    fi
else
    note "ARC headers present: none (no ARC signer on this host, as expected)"
fi

# --- Amavis reinjection ----------------------------------------------------

if grep -Eiq '^X-Virus-Scanned:' "$message"; then
    note "Amavis header found: X-Virus-Scanned"
elif grep -Eiq '^X-Spam-Status:' "$message"; then
    note "Amavis header found: X-Spam-Status"
else
    note "WARNING: no Amavis header found; check Amavis reinjection"
fi

# --- Service and socket ----------------------------------------------------

if command -v systemctl >/dev/null 2>&1; then
    systemctl is-active --quiet "$SERVICE" || fail "$SERVICE is not active"
fi
[ -S "$SOCKET" ] || fail "Milter socket is missing: $SOCKET"
ls -l "$SOCKET"

# --- Dovecot delivery ------------------------------------------------------

if [ -n "$MAILBOX_DIR" ]; then
    note "Dovecot delivery confirmed by message presence in $MAILBOX_DIR"
fi

# --- Log hints -------------------------------------------------------------

if [ -r /var/log/mail.log ]; then
    note "Recent MIMEFence log lines:"
    grep -i 'mimefence' /var/log/mail.log | tail -n 10 || true
    note "Recent OpenDKIM verification lines:"
    grep -iE 'opendkim|dkim=' /var/log/mail.log | tail -n 10 || true
fi

note "PASS: delivered message has the required MIMEFence headers"
note "Status: $status; findings: $findings"
note "Run with FAIL_OPEN=1 for the separate fail-open delivery check"
if [ -n "$BASELINE_EML" ]; then
    note "ARC header counts match the baseline"
fi
exit 0
