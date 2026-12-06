#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Distutils/setuptools packaging for FirewallMgr.

Installs the FirewallMgr package, entry scripts, privileged helper scripts,
sudoers fragments, Polkit actions, XDG desktop/autostart files, hicolor icons,
and translations.
"""

import glob
import os
import re
import sys
from platform import system
from subprocess import run
from setuptools import setup, Command
from DistUtilsExtra.command.build_extra import build_extra
from DistUtilsExtra.command.build_i18n import build_i18n
from DistUtilsExtra.command.clean_i18n import clean_i18n

__VERSION__ = '1.0'
PROGRAM_VERSION = __VERSION__

PREFIX = '/usr/local' if system() in ('FreeBSD', 'MidnightBSD', 'DragonFly') else sys.prefix
_LOCALE_RE = re.compile(r'^[a-zA-Z]{2,3}(?:_[a-zA-Z]{2})?$')


def _translation_sources():
    """Return explicit list of Python source files scanned by xgettext."""
    return (
        sorted(glob.glob('FirewallMgr/*.py'))
        + sorted(glob.glob('FirewallMgr/backends/*.py'))
        + ['firewallmgr', 'firewallmgr-tray']
    )


def datafilelist(installbase, sourcebase):
    """Map a source directory tree onto its install destination."""
    data_file_list = []
    if not os.path.isdir(sourcebase):
        return data_file_list
    for root, _, files in os.walk(sourcebase):
        if files:
            file_list = [os.path.join(root, name) for name in files]
            data_file_list.append((root.replace(sourcebase, installbase), file_list))
    return data_file_list


class UpdateTranslationsCommand(Command):
    """Custom command to extract messages and update .po files."""

    description = 'Extract messages to .pot and update .po'
    user_options = []

    def initialize_options(self):
        """Set up the command's options. This command takes none."""

    def finalize_options(self):
        """Validate the command's options. This command takes none."""

    def run(self):
        """Extract messages into the .pot file and merge them into every .po."""
        pot_file = 'po/firewallmgr.pot'
        po_files = sorted(glob.glob('po/*.po'))
        print("Extracting messages to .pot file...")
        run(
            ['xgettext', '--from-code=UTF-8', '-L', 'Python', '-o', pot_file]
            + _translation_sources(),
            check=False,
        )
        print("Updating .po files with new translations...")
        for po_file in po_files:
            print(f"Updating {po_file}...")
            run(['msgmerge', '-U', po_file, pot_file], check=False)
        print("Translation update complete.")


class CreateTranslationCommand(Command):
    """Custom command to create a new .po file for a specific language."""

    locale = None
    description = 'Create a new .po file for the specified language'
    user_options = [
        ('locale=', 'l', 'Locale code for the new translation (e.g., pt_BR, es, fr)')
    ]

    def initialize_options(self):
        """Set the locale option to its unset default."""
        self.locale = None

    def finalize_options(self):
        """Validate the requested locale code strictly."""
        if self.locale is None or not _LOCALE_RE.fullmatch(self.locale):
            raise ValueError(
                'You must specify a valid locale code (e.g., --locale=pt_BR or --locale=fr)'
            )

    def run(self):
        """Create a .po file for the requested locale, extracting .pot first."""
        pot_file = 'po/firewallmgr.pot'
        po_dir = 'po'
        po_file = os.path.join(po_dir, f'{self.locale}.po')
        if not os.path.exists(pot_file):
            print("Extracting messages to .pot file...")
            run(
                ['xgettext', '--from-code=UTF-8', '-L', 'Python', '-o', pot_file]
                + _translation_sources(),
                check=False,
            )
        if not os.path.exists(po_file):
            print(f"Creating new {po_file} for locale '{self.locale}'...")
            os.makedirs(po_dir, exist_ok=True)
            run(
                [
                    'msginit',
                    f'--locale={self.locale}.UTF-8',
                    f'--input={pot_file}',
                    f'--output-file={po_file}',
                ],
                check=False,
            )
        else:
            print(f"PO file for locale '{self.locale}' already exists: {po_file}")


_STAGED = (
    any(arg == '--root' or arg.startswith('--root=') for arg in sys.argv)
    or bool(os.environ.get('STAGEDIR'))
)
_DATA_PREFIX = '' if _STAGED else f'{PREFIX}/'

firewallmgr_share = [
    'src/firewallmgr-helper.py',
    'src/ipfw-custom-rules.sh',
]

data_files = [
    (f'{_DATA_PREFIX}etc/xdg/autostart', ['src/firewallmgr.desktop']),
    (f'{_DATA_PREFIX}share/applications', ['firewallmgr.desktop']),
    (f'{_DATA_PREFIX}share/firewallmgr', firewallmgr_share),
    (f'{_DATA_PREFIX}etc/sudoers.d', ['src/sudoers.d/firewallmgr']),
    (f'{_DATA_PREFIX}share/polkit-1/actions', ['src/polkit/org.ghostbsd.firewallmgr.policy']),
]

data_files.extend(datafilelist(f'{_DATA_PREFIX}share/icons/hicolor', 'src/icons'))
data_files.extend(datafilelist(f'{_DATA_PREFIX}share/locale', 'build/mo'))

setup(
    name="FirewallMgr",
    version=PROGRAM_VERSION,
    description="FirewallMgr is a graphical tool to manage FreeBSD/GhostBSD firewalls (IPFW, PF, IPFILTER)",
    license='BSD',
    author='GhostBSD',
    url='https://github.com/mbnunes/firewallmgr',
    package_dir={'': '.'},
    data_files=data_files,
    install_requires=['setuptools'],
    packages=['FirewallMgr', 'FirewallMgr.backends'],
    scripts=['firewallmgr', 'firewallmgr-tray'],
    cmdclass={
        'create_translation': CreateTranslationCommand,
        'update_translations': UpdateTranslationsCommand,
        'build': build_extra,
        'build_i18n': build_i18n,
        'clean': clean_i18n,
    },
)

if not _STAGED and any(arg in sys.argv for arg in ('install', 'install_data')):
    run(
        ['gtk-update-icon-cache', '-f', f'{PREFIX}/share/icons/hicolor'],
        check=False,
    )
