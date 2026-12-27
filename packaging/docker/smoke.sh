#!/usr/bin/env bash
set -euo pipefail

SOCKET=/var/spool/postfix/mimefence/mimefence.sock
RECIPIENT=testuser
SUBJECT="MIMEFence container smoke [run $$]"

fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "$*"; }

# Prepare recipient mailbox.
useradd -m -s /bin/bash "$RECIPIENT" 2>/dev/null || true
rm -f "/var/mail/$RECIPIENT"

# Configure Postfix for local delivery and the MIMEFence Milter.
postconf -e "myhostname = localhost"
postconf -e "mydestination = localhost, localhost.localdomain"
postconf -e "milter_default_action = accept"
postconf -e "smtpd_milters = unix:$SOCKET"
postconf -e "non_smtpd_milters = unix:$SOCKET"
postconf -e "milter_connect_macros = i {daemon_name} {daemon_addr} {daemon_port}"
postconf -e "milter_protocol = 6"
# Allow unauthenticated local submission.
postconf -e "smtpd_recipient_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination"
postconf -e "mynetworks = 127.0.0.0/8 [::1]/128"

mkdir -p "$(dirname "$SOCKET")"
chown postfix:postfix "$(dirname "$SOCKET")" 2>/dev/null || true

# Disable chroot for the smtp service so the Milter socket path resolves.
sed -i 's/^smtp[[:space:]]\+inet[[:space:]]\+n[[:space:]]\+-[[:space:]]\+y[[:space:]]\+-[[:space:]]\+-[[:space:]]\+smtpd/smtp      inet  n       -       n       -       -       smtpd/' /etc/postfix/master.cf

# Start MIMEFence in shadow mode.
/usr/local/bin/mimefence milter \
  --socket "$SOCKET" \
  --mode shadow \
  --scan-timeout 30s \
  --max-message-bytes 67108864 \
  --max-connections 64 \
  > /tmp/mimefence.log 2>&1 &
MIMEFENCE_PID=$!
# Wait for socket.
for i in $(seq 1 50); do
  [ -S "$SOCKET" ] && break
  sleep 0.2
done
[ -S "$SOCKET" ] || { cat /tmp/mimefence.log; fail "MIMEFence socket not created"; }
chmod 0666 "$SOCKET"

# Start Postfix.
postfix start || { cat /var/log/mail.log 2>/dev/null || true; fail "postfix failed to start"; }
# Wait for postfix to be ready.
sleep 2

# Build and send a test message.
TMPDIR=$(mktemp -d)
cat > "$TMPDIR/msg.eml" <<EOF
From: sender@example.org
To: ${RECIPIENT}@localhost
Subject: ${SUBJECT}
Date: $(date -R)
Message-ID: <smoke-$$@localhost>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

This is an automated MIMEFence container smoke test.
EOF

python3 - "$RECIPIENT" "$TMPDIR/msg.eml" <<'PY' || fail "smtp send failed"
import smtplib, sys
recipient, path = sys.argv[1], sys.argv[2]
with open(path) as f:
    data = f.read()
with smtplib.SMTP("127.0.0.1", 25, timeout=30) as smtp:
    smtp.sendmail("sender@example.org", [f"{recipient}@localhost"], data)
PY

# Wait for delivery.
for i in $(seq 1 100); do
  if [ -f "/var/mail/$RECIPIENT" ] && grep -Fq "Subject: $SUBJECT" "/var/mail/$RECIPIENT"; then
    break
  fi
  sleep 0.5
done

MAILFILE="/var/mail/$RECIPIENT"
[ -f "$MAILFILE" ] || { cat /var/log/mail.log 2>/dev/null || true; cat /tmp/mimefence.log; fail "no delivered mail"; }
grep -Fq "Subject: $SUBJECT" "$MAILFILE" || { cat /var/log/mail.log 2>/dev/null || true; fail "subject not found in delivered mail"; }

# Check required MIMEFence headers.
count() { grep -Eic "^$1:" "$MAILFILE" || true; }
value() { grep -Eim1 "^$1:" "$MAILFILE" | sed -E "s/^$1:[[:space:]]*//I" | tr -d '\r'; }

[ "$(count 'X-MIMEFence-Version')" -eq 1 ] || fail "expected one X-MIMEFence-Version"
[ "$(value 'X-MIMEFence-Version')" = "1" ] || fail "X-MIMEFence-Version must be 1"
[ "$(count 'X-MIMEFence-Mode')" -eq 1 ] || fail "expected one X-MIMEFence-Mode"
[ "$(value 'X-MIMEFence-Mode')" = "shadow" ] || fail "X-MIMEFence-Mode must be shadow"
[ "$(count 'X-MIMEFence-Status')" -eq 1 ] || fail "expected one X-MIMEFence-Status"
status=$(value 'X-MIMEFence-Status')
case "$status" in clean|suspicious|unavailable) ;; *) fail "invalid status: $status" ;; esac
[ "$(count 'X-MIMEFence-Findings')" -eq 1 ] || fail "expected one X-MIMEFence-Findings"
findings=$(value 'X-MIMEFence-Findings')
[[ "$findings" =~ ^[0-9]+$ ]] || fail "findings must be number"

note "PASS: delivered message has required MIMEFence headers (status=$status findings=$findings)"

# Cleanup.
postfix stop >/dev/null 2>&1 || true
kill "$MIMEFENCE_PID" 2>/dev/null || true
wait "$MIMEFENCE_PID" 2>/dev/null || true
exit 0