#!/bin/sh
# Load FirewallMgr custom IPFW rules after /etc/rc.firewall completes.
# Referenced via firewall_coscripts in /etc/rc.conf.
#
# All FirewallMgr rules live in dedicated IPFW set 20 so set 0 (/etc/rc.firewall)
# system rules are never altered or deleted.

# Disable pathname expansion (globbing) so characters like * or ? can never
# expand against filesystem entries when splitting rule tokens.
set -f

RULES_FILE="/usr/local/etc/firewallmgr/ipfw.rules"
IPFW="/sbin/ipfw"
FWM_SET="20"

if [ ! -x "${IPFW}" ]; then
    exit 0
fi

case "${1:-start}" in
    stop|quietstop|onestop|faststop)
        "${IPFW}" -q delete set "${FWM_SET}" 2>/dev/null || true
        exit 0
        ;;
    start|quietstart|onestart|faststart|restart|quietrestart|onerestart)
        ;;
    *)
        exit 0
        ;;
esac

# Refuse symlinks, non-regular files, or files not owned by root (uid 0).
if [ -L "${RULES_FILE}" ] || [ ! -f "${RULES_FILE}" ] || [ ! -r "${RULES_FILE}" ]; then
    exit 0
fi
if [ "$(stat -f '%u' "${RULES_FILE}" 2>/dev/null || echo 1)" != "0" ]; then
    exit 0
fi

# Delete only previous FirewallMgr rules in set 20; never touch set 0.
"${IPFW}" -q delete set "${FWM_SET}" 2>/dev/null || true

while IFS= read -r line; do
    # Strip any trailing IPFW comment (" // ...") before tokenizing
    cmd="${line%% // *}"
    case "${cmd}" in
        ""|\#*)
            continue
            ;;
        add\ [0-9]*\ set\ 20\ *)
            # shellcheck disable=SC2086
            "${IPFW}" -q ${cmd}
            ;;
    esac
done < "${RULES_FILE}"
