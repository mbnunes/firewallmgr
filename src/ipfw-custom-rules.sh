#!/bin/sh
# Load FirewallMgr custom IPFW rules after /etc/rc.firewall completes.
# Referenced via firewall_coscripts in /etc/rc.conf.
#
# All FirewallMgr rules live in dedicated IPFW set 20 so set 0 (/etc/rc.firewall)
# system rules are never altered or deleted.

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

if [ ! -r "${RULES_FILE}" ]; then
    exit 0
fi

# Delete only previous FirewallMgr rules in set 20; never touch set 0.
"${IPFW}" -q delete set "${FWM_SET}" 2>/dev/null || true

while IFS= read -r line; do
    case "${line}" in
        ""|\#*)
            continue
            ;;
        add\ *)
            # shellcheck disable=SC2086
            "${IPFW}" -q ${line}
            ;;
    esac
done < "${RULES_FILE}"
