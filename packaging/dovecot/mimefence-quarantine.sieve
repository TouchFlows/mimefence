# MIMEFence optional Dovecot Sieve rule (quarantine mode).
#
# Moves external mail tagged by MIMEFence quarantine mode to the Quarantine
# folder. Use it only while the Milter runs in quarantine mode.
#
# Install steps, the SOGo filter order and rollback are in docs/sogo.md.
#
# Install on the Dovecot LDA host (ns3086):
#   1. Merge this rule into the global before-script
#      /var/vmail/sieve/dovecot.sieve (sieve_before in the Dovecot config),
#      or include it from that script with the same require and rule.
#   2. Compile the script: sievec /var/vmail/sieve/dovecot.sieve
#   3. Make sure the Dovecot LDA user (vmail on iRedMail) can read the file.
#   4. Send a test message through port 25 and check that it lands in the
#      Quarantine mailbox. The mailbox is created on first use (:create).
#   5. Check /var/log/dovecot-sieve.log for Sieve errors.
#
# SOGo filter order: the global before-script (sieve_before) runs before the
# SOGo user script. This rule uses fileinto and stop, so quarantined mail
# leaves the inbox path and a later SOGo user filter cannot move it back.
#
# The rule matches only the trusted result headers from the MIMEFence header
# contract. All four must match: Version 1, Mode quarantine, Status suspicious
# and Decision quarantine. Shadow mode never sets Mode quarantine. Suspicious
# mail below the configured block threshold has Decision continue and does not
# match this rule.

require ["fileinto", "mailbox"];

if allof (
    header :is "X-MIMEFence-Version" "1",
    header :is "X-MIMEFence-Mode" "quarantine",
    header :is "X-MIMEFence-Status" "suspicious",
    header :is "X-MIMEFence-Decision" "quarantine"
) {
    fileinto :create "Quarantine";
    stop;
}
