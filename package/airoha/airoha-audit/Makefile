# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-audit
PKG_VERSION:=1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/airoha-audit
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=Airoha AN7581 network behavior audit (dnsmasq + conntrack)
  DEPENDS:=@TARGET_airoha +libubox +libubus
endef

define Package/airoha-audit/description
 Observation-only L7/L4 behavior audit inspired by ZWRT zte-audit and adapted
 to AN7581: dnsmasq --log-queries (DNS host/qtype/client), nf_conntrack
 (flow byte deltas and [OFFLOAD]/[HW_OFFLOAD] state) and dhcp.leases/ARP
 client mapping. Serves ubus "airoha.audit" for LuCI. Disabled by default;
 never blocks or reshapes traffic. HW-offloaded flows bypass the CPU, so
 TLS SNI/HTTP Host inspection is not available for offloaded flows.
endef

define Package/airoha-audit/conffiles
/etc/config/airoha_audit
endef

TARGET_CFLAGS += -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Os -ffunction-sections -fdata-sections
TARGET_LDFLAGS += -Wl,--gc-sections

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) \
		$(PKG_BUILD_DIR)/airoha_auditd.c \
		$(TARGET_LDFLAGS) -lubox -lubus -o $(PKG_BUILD_DIR)/airoha-auditd
endef

define Package/airoha-audit/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/config $(1)/etc/init.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/airoha-auditd $(1)/usr/sbin/airoha-auditd
	$(INSTALL_CONF) ./files/airoha_audit.config $(1)/etc/config/airoha_audit
	$(INSTALL_BIN) ./files/airoha-audit.init $(1)/etc/init.d/airoha-audit
endef

$(eval $(call BuildPackage,airoha-audit))
