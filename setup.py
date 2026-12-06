#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Distutils/setuptools packaging for FirewallMgr.

Installs the FirewallMgr package, entry scripts, privileged helper scripts,
sudoers fragments, XDG desktop/autostart files, hicolor icons, and translations.
"""

import glob
import os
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


def datafilelist(installbase, sourcebase):
    """Map a source directory tree onto its install destination.

    Args:
        installbase (str): Directory the tree is installed under.
        sourcebase (str): Directory the tree is read from.

    Returns:
        list[tuple[str, list[str]]]: A (destination, files) pair per directory,
        in the form setup()'s data_files expects.
    """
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
        po_files = glob.glob('po/*.po')
        print("Extracting messages to .pot file...")
        sources = 'FirewallMgr/*.py FirewallMgr/backends/*.py firewallmgr firewallmgr-tray'
        os.system(f'xgettext --from-code=UTF-8 -L Python -o {pot_file} {sources}')
        print("Updating .po files with new translations...")
        for po_file in po_files:
            print(f"Updating {po_file}...")
            os.system(f'msgmerge -U {po_file} {pot_file}')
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
        """Check that a locale was given."""
        if self.locale is None:
            raise ValueError("You must specify the locale code (e.g., --locale=pt_BR)")

    def run(self):
        """Create a .po file for the requested locale, extracting .pot first."""
        pot_file = 'po/firewallmgr.pot'
        po_dir = 'po'
        po_file = os.path.join(po_dir, f'{self.locale}.po')
        if not os.path.exists(pot_file):
            print("Extracting messages to .pot file...")
            sources = 'FirewallMgr/*.py FirewallMgr/backends/*.py firewallmgr firewallmgr-tray'
            os.system(f'xgettext --from-code=UTF-8 -L Python -o {pot_file} {sources}')
        if not os.path.exists(po_file):
            print(f"Creating new {po_file} for locale '{self.locale}'...")
            os.makedirs(po_dir, exist_ok=True)
            os.system(
                f'msginit --locale={self.locale}.UTF-8 '
                f'--input={pot_file} --output-file={po_file}'
            )
        else:
            print(f"PO file for locale '{self.locale}' already exists: {po_file}")


firewallmgr_share = [
    'src/firewallmgr-helper.py',
    'src/ipfw-custom-rules.sh',
]

data_files = [
    (f'{PREFIX}/etc/xdg/autostart', ['src/firewallmgr.desktop']),
    (f'{PREFIX}/share/applications', ['firewallmgr.desktop']),
    (f'{PREFIX}/share/firewallmgr', firewallmgr_share),
    (f'{PREFIX}/etc/sudoers.d', ['src/sudoers.d/firewallmgr']),
    (f'{PREFIX}/share/polkit-1/actions', ['src/polkit/org.ghostbsd.firewallmgr.policy']),
]

data_files.extend(datafilelist(f'{PREFIX}/share/icons/hicolor', 'src/icons'))
data_files.extend(datafilelist(f'{PREFIX}/share/locale', 'build/mo'))

setup(
    name="FirewallMgr",
    version=PROGRAM_VERSION,
    description="FirewallMgr is a graphical tool to manage FreeBSD/GhostBSD firewalls (IPFW, PF, IPFILTER)",
    license='BSD',
    author='GhostBSD',
    url='https://github.com/GhostBSD/firewallmgr/',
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

if any(arg in sys.argv for arg in ('install', 'install_data')):
    run(
        f'gtk-update-icon-cache -f {PREFIX}/share/icons/hicolor',
        shell=True,
        check=False,
    )
