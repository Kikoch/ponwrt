# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI Support for Airoha AN7581 Network Behavior Audit
LUCI_DEPENDS:=@TARGET_airoha +luci-base +airoha-audit
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-airoha-audit
PKG_VERSION:=1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
