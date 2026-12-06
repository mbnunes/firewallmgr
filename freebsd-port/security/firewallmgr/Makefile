PORTNAME=	firewallmgr
DISTVERSIONPREFIX=	v
DISTVERSION=	1.0
CATEGORIES=	security sysutils

MAINTAINER=	mutila@gmail.com
COMMENT=	Graphical GTK3 firewall manager for IPFW, PF, and IPFILTER
WWW=		https://github.com/mbnunes/firewallmgr

LICENSE=	BSD3CLAUSE
LICENSE_FILE=	${WRKSRC}/LICENSE

BUILD_DEPENDS=	${PYTHON_PKGNAMEPREFIX}python-distutils-extra>0:devel/py-python-distutils-extra@${PY_FLAVOR}
RUN_DEPENDS=	${PYTHON_PKGNAMEPREFIX}pygobject>0:devel/py-pygobject@${PY_FLAVOR} \
		hicolor-icon-theme>0:misc/hicolor-icon-theme \
		pkexec:sysutils/polkit \
		sudo:security/sudo

USES=		desktop-file-utils gettext gnome python shebangfix
USE_GITHUB=	yes
GH_ACCOUNT=	mbnunes
USE_GNOME=	gtk30 intltool:build
USE_PYTHON=	autoplist distutils noflavors

SHEBANG_FILES=	src/firewallmgr-helper.py

INSTALLS_ICONS=	yes
NO_ARCH=	yes

OPTIONS_DEFINE=		APPINDICATOR
OPTIONS_DEFAULT=	APPINDICATOR

APPINDICATOR_DESC=		System tray support via Ayatana AppIndicator
APPINDICATOR_RUN_DEPENDS=	libayatana-appindicator>0:devel/libayatana-appindicator

post-install:
	${CHMOD} 0440 ${STAGEDIR}${PREFIX}/etc/sudoers.d/firewallmgr
	${CHMOD} 0755 ${STAGEDIR}${PREFIX}/share/firewallmgr/firewallmgr-helper.py
	${CHMOD} 0755 ${STAGEDIR}${PREFIX}/share/firewallmgr/ipfw-custom-rules.sh

.include <bsd.port.mk>
