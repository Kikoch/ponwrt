# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-hwqos
PKG_VERSION:=2.1
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/airoha-hwqos
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=Airoha AN7581 native NPU hardware SQM (HTB/ETS + PPE QID)
  DEPENDS:=@TARGET_airoha +tc-full +kmod-sched-ets +kmod-sched-flower \
    +kmod-sched-act-police +rpcd-mod-file
endef

define Package/airoha-hwqos/description
 Native AN7581/AN7583 hardware SQM inspired by ZWRT ZTE SQM: nftables
 priority classification -> flowtable 708/999-05 -> PPE AIROHA_FOE_QID,
 QDMA1 HTB/ETS offload shaping and 8-queue WRR/SP scheduling, per-host and
 per-port priority, elephant-flow demotion, RTT-EWMA autorate and a LuCI
 cockpit. Disabled by default to preserve wire-speed hardware forwarding.
endef

define Package/airoha-hwqos/conffiles
/etc/config/airoha_hwqos
endef

define Build/Prepare
	:
endef

define Build/Compile
	:
endef

define Package/airoha-hwqos/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/iface \
		$(1)/usr/libexec $(1)/usr/share/luci/menu.d \
		$(1)/usr/share/rpcd/acl.d $(1)/www/luci-static/resources/view/airoha_hwqos
	$(INSTALL_CONF) ./etc/config/airoha_hwqos $(1)/etc/config/airoha_hwqos
	$(INSTALL_BIN) ./etc/init.d/airoha-hwqos $(1)/etc/init.d/airoha-hwqos
	$(INSTALL_DATA) ./etc/hotplug.d/iface/96-airoha-hwqos $(1)/etc/hotplug.d/iface/96-airoha-hwqos
	$(INSTALL_BIN) ./usr/libexec/airoha-hwqos.sh $(1)/usr/libexec/airoha-hwqos.sh
	$(INSTALL_BIN) ./usr/libexec/airoha-hwqos-autorate $(1)/usr/libexec/airoha-hwqos-autorate
	$(INSTALL_DATA) ./usr/share/luci/menu.d/luci-app-airoha-hwqos.json \
		$(1)/usr/share/luci/menu.d/luci-app-airoha-hwqos.json
	$(INSTALL_DATA) ./usr/share/rpcd/acl.d/luci-app-airoha-hwqos.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-airoha-hwqos.json
	$(INSTALL_DATA) ./www/luci-static/resources/view/airoha_hwqos/config.js \
		$(1)/www/luci-static/resources/view/airoha_hwqos/config.js
endef

$(eval $(call BuildPackage,airoha-hwqos))
