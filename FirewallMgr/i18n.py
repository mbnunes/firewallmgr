"""Internationalization (i18n) helper for FirewallMgr.

Binds the ``FirewallMgr`` gettext domain against the installed locale
directory (``/usr/local/share/locale`` on FreeBSD/GhostBSD), falling back to a
local ``build/mo`` directory when running directly from a source checkout.
"""

import gettext
import os
import sys
from platform import system

PREFIX = '/usr/local' if system() in ('FreeBSD', 'MidnightBSD', 'DragonFly') else sys.prefix
DOMAIN = 'FirewallMgr'


def _resolve_locale_dir():
    """Return the best available locale directory."""
    installed = os.path.join(PREFIX, 'share', 'locale')
    local_mo = os.path.abspath(
        os.path.join(os.path.dirname(__file__), '..', 'build', 'mo')
    )
    if os.path.isdir(local_mo) and not os.path.isdir(os.path.join(installed, 'pt_BR')):
        return local_mo
    return installed


LOCALE_DIR = _resolve_locale_dir()
gettext.bindtextdomain(DOMAIN, LOCALE_DIR)
gettext.textdomain(DOMAIN)
_ = gettext.gettext
ngettext = gettext.ngettext
