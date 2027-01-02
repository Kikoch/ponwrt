// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
/*
 * airoha_auditd: Airoha AN7581 home-network behavior audit daemon.
 *
 * Inspired by ZWRT zte-audit but adapted to AN7581 hardware: there is no
 * /dev/nnp L7 audit channel, so records come from three CPU-visible sources:
 *   1. dnsmasq --log-queries via `logread -f` (DNS host, type, client IP)
 *   2. /proc/net/nf_conntrack (flows, byte deltas, [OFFLOAD]/[HW_OFFLOAD])
 *   3. /tmp/dhcp.leases + /proc/net/arp (client MAC / hostname mapping)
 *
 * HW-offloaded flows bypass the CPU netfilter fast path, so L7 SNI/HTTP Host
 * inspection is intentionally not claimed; DNS queries and conntrack metadata
 * remain visible regardless of PPE offload state.
 *
 * Zero external runtime dependencies beyond libubox + libubus, static bounded
 * memory, tmpfs-only live state; never blocks or alters traffic (observation
 * only). Disabled by default via UCI.
 */

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <netdb.h>

#include <libubox/blobmsg_json.h>
#include <libubox/uloop.h>
#include <libubus.h>

#include "airoha_audit_match.h"

#define AA_UCI_PATH		"/etc/config/airoha_audit"
#define AA_LEASES		"/tmp/dhcp.leases"
#define AA_ARP			"/proc/net/arp"
#define AA_CONNTRACK		"/proc/net/nf_conntrack"
#define AA_STATE_DIR		"/tmp/run/airoha-audit"

#define AA_MAX_REC		1024U
#define AA_MAX_DNS		1024U
#define AA_MAX_IPHOST		512U
#define AA_MAX_CLIENTS		256U
#define AA_MAX_RULES		24U
#define AA_MAX_LOGS		64U
#define AA_MAX_ALERTS		64U
#define AA_MAX_CT		4096U
#define AA_RULE_VAL_LEN		128U
#define AA_RULE_NAME_LEN	32U
#define AA_HOST_LEN		128U
#define AA_LOG_MSG_LEN		192U

struct aa_record {
	uint64_t ts;
	uint64_t bytes;
	uint32_t packs;
	uint8_t  mac[6];
	uint8_t  family;
	uint8_t  hw;
	uint8_t  sev;		/* 0=info, 1=warn, 2=err */
	char client[48];
	char host[AA_HOST_LEN];
	char extra[96];
	char ip[64];
	char peer[64];
	char proto[12];
	char l4[12];
	char action[24];
	char rule[AA_RULE_NAME_LEN];
	uint16_t port;
};

struct aa_dns_query {
	uint64_t ts;
	char ip[64];
	char host[AA_HOST_LEN];
	char qtype[12];
};

struct aa_iphost {
	uint64_t ts;
	char ip[64];
	char host[AA_HOST_LEN];
};

struct aa_client {
	uint64_t last_ts;
	uint64_t bytes;
	uint32_t conns;
	uint32_t hw_conns;
	uint32_t domains;
	uint8_t  mac[6];
	char ip[64];
	char name[64];
};

struct aa_ct_entry {
	uint64_t bytes;
	uint64_t ts;
	uint32_t packs;
	uint8_t  hw;
};

struct aa_rule {
	uint32_t hits;
	uint16_t start_min, end_min;
	uint8_t  field, match, whitelist, severity;
	char name[AA_RULE_NAME_LEN];
	char value[AA_RULE_VAL_LEN];
};

struct aa_log {
	uint64_t ts;
	char msg[AA_LOG_MSG_LEN];
	char rule[AA_RULE_NAME_LEN];
	char host[AA_HOST_LEN];
	uint8_t sev;
};

enum {
	AA_POLICY_LIST, AA_POLICY_SINCE, AA_POLICY_LIMIT, AA_POLICY_OFFSET,
	AA_POLICY_Q, AA_POLICY_MAC, AA_POLICY_PROTO, AA_POLICY_ACTION,
	AA_POLICY_HW, AA_POLICY_KIND, AA_POLICY_FORMAT,
};

static const struct blobmsg_policy g_list_policy[] = {
	[AA_POLICY_LIMIT]  = { .name = "limit",  .type = BLOBMSG_TYPE_INT32 },
	[AA_POLICY_OFFSET] = { .name = "offset", .type = BLOBMSG_TYPE_INT32 },
	[AA_POLICY_SINCE]  = { .name = "since",  .type = BLOBMSG_TYPE_INT64 },
	[AA_POLICY_Q]      = { .name = "q",      .type = BLOBMSG_TYPE_STRING },
	[AA_POLICY_MAC]    = { .name = "mac",    .type = BLOBMSG_TYPE_STRING },
	[AA_POLICY_PROTO]  = { .name = "proto",  .type = BLOBMSG_TYPE_STRING },
	[AA_POLICY_ACTION] = { .name = "action", .type = BLOBMSG_TYPE_STRING },
	[AA_POLICY_HW]     = { .name = "hw",     .type = BLOBMSG_TYPE_INT32 },
};

static const struct blobmsg_policy g_export_policy[] = {
	[AA_POLICY_FORMAT] = { .name = "format", .type = BLOBMSG_TYPE_STRING },
	[AA_POLICY_KIND]   = { .name = "kind",   .type = BLOBMSG_TYPE_STRING },
	[AA_POLICY_LIMIT]  = { .name = "limit",  .type = BLOBMSG_TYPE_INT32 },
	[AA_POLICY_SINCE]  = { .name = "since",  .type = BLOBMSG_TYPE_INT64 },
};

static const struct blobmsg_policy g_clear_policy[] = {
	[AA_POLICY_KIND] = { .name = "kind", .type = BLOBMSG_TYPE_STRING },
};

static struct {
	bool enabled, log_dns, log_l4, syslog_enable;
	uint32_t poll_sec, dedup_sec, max_records, alert_silence_sec;
} g_cfg = {
	.enabled = false, .log_dns = true, .log_l4 = true,
	.poll_sec = 5, .dedup_sec = 10, .max_records = 1024,
	.alert_silence_sec = 300,
};

static struct aa_record g_records[AA_MAX_REC];
static uint32_t g_rec_head, g_rec_count, g_rec_total, g_rec_drop;
static struct aa_dns_query g_dns[AA_MAX_DNS];
static uint32_t g_dns_head, g_dns_count, g_dns_total;
static struct aa_iphost g_iphost[AA_MAX_IPHOST];
static uint32_t g_iphost_head, g_iphost_count;
static struct aa_client g_clients[AA_MAX_CLIENTS];
static uint32_t g_client_count;
static struct aa_rule g_rules[AA_MAX_RULES];
static uint32_t g_rule_count;
static struct aa_log g_logs[AA_MAX_LOGS];
static uint32_t g_log_head, g_log_count;
static struct aa_ct_entry g_ct[AA_MAX_CT];

static struct ubus_context *g_ubus;
static struct uloop_fd g_dns_fd;
static struct uloop_timeout g_poll_timer;
static pid_t g_logread_pid = -1;
static char g_dns_buf[4096];
static size_t g_dns_buf_len;
static uint64_t g_start_ts, g_ct_scans, g_hw_flows, g_alert_count, g_last_alert_ts;
static struct blob_buf g_bb;
static volatile sig_atomic_t g_quit;

static uint64_t now_sec(void)
{
	return (uint64_t)time(NULL);
}

static void add_log(uint8_t sev, const char *rule, const char *host,
		    const char *msg)
{
	struct aa_log *l = &g_logs[g_log_head];

	memset(l, 0, sizeof(*l));
	l->ts = now_sec();
	l->sev = sev;
	snprintf(l->rule, sizeof(l->rule), "%s", rule ? rule : "");
	snprintf(l->host, sizeof(l->host), "%s", host ? host : "");
	snprintf(l->msg, sizeof(l->msg), "%s", msg ? msg : "");
	g_log_head = (g_log_head + 1U) % AA_MAX_LOGS;
	if (g_log_count < AA_MAX_LOGS)
		g_log_count++;
	if (g_cfg.syslog_enable)
		syslog(sev >= 2U ? LOG_ERR : (sev == 1U ? LOG_WARNING : LOG_INFO),
		       "audit rule=%s host=%s %s", l->rule, l->host, l->msg);
}

static void add_iphost(const char *ip, const char *host)
{
	struct aa_iphost *h;

	if (!ip || !ip[0] || !host || !host[0])
		return;
	for (uint32_t i = 0; i < g_iphost_count; i++) {
		h = &g_iphost[(g_iphost_head + AA_MAX_IPHOST - 1U - i) % AA_MAX_IPHOST];
		if (!strcmp(h->ip, ip) && !strcmp(h->host, host)) {
			h->ts = now_sec();
			return;
		}
	}
	h = &g_iphost[g_iphost_head];
	h->ts = now_sec();
	snprintf(h->ip, sizeof(h->ip), "%s", ip);
	snprintf(h->host, sizeof(h->host), "%s", host);
	g_iphost_head = (g_iphost_head + 1U) % AA_MAX_IPHOST;
	if (g_iphost_count < AA_MAX_IPHOST)
		g_iphost_count++;
}

static void find_host_by_ip(const char *ip, char *out, size_t outsz)
{
	for (uint32_t i = 0; i < g_iphost_count; i++) {
		struct aa_iphost *h =
			&g_iphost[(g_iphost_head + AA_MAX_IPHOST - 1U - i) % AA_MAX_IPHOST];
		if (!strcmp(h->ip, ip)) {
			snprintf(out, outsz, "%s", h->host);
			return;
		}
	}
	out[0] = '\0';
}

static struct aa_client *client_find_or_add(const char *ip, const uint8_t mac[6],
					    const char *name)
{
	struct aa_client *c;

	for (uint32_t i = 0; i < g_client_count; i++) {
		c = &g_clients[i];
		if (!strcmp(c->ip, ip))
			return c;
	}
	if (g_client_count >= AA_MAX_CLIENTS) {
		uint32_t oldest = 0;

		for (uint32_t i = 1; i < g_client_count; i++)
			if (g_clients[i].last_ts < g_clients[oldest].last_ts)
				oldest = i;
		c = &g_clients[oldest];
		memset(c, 0, sizeof(*c));
	} else {
		c = &g_clients[g_client_count++];
		memset(c, 0, sizeof(*c));
	}
	snprintf(c->ip, sizeof(c->ip), "%s", ip);
	if (mac)
		memcpy(c->mac, mac, 6);
	if (name)
		snprintf(c->name, sizeof(c->name), "%s", name);
	return c;
}

static void refresh_clients(void)
{
	FILE *f;
	char line[512];

	f = fopen(AA_LEASES, "r");
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			uint32_t secs = 0;
			char mac[32] = "", ip[64] = "", name[128] = "";
			uint8_t addr[6] = {0};

			if (sscanf(line, "%u %31s %63s %127s", &secs, mac, ip, name) < 3)
				continue;
			if (sscanf(mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
				   &addr[0], &addr[1], &addr[2],
				   &addr[3], &addr[4], &addr[5]) != 6)
				continue;
			struct aa_client *c = client_find_or_add(ip, addr,
				name[0] == '*' ? NULL : name);
			c->last_ts = now_sec();
		}
		fclose(f);
	}
	f = fopen(AA_ARP, "r");
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			char ip[64] = "", mac[32] = "", dev[32] = "";
			uint8_t addr[6] = {0};

			if (sscanf(line, "%63s %*s %*s %31s %*s %31s", ip, mac, dev) != 3)
				continue;
			if (sscanf(mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
				   &addr[0], &addr[1], &addr[2],
				   &addr[3], &addr[4], &addr[5]) != 6)
				continue;
			struct aa_client *c = client_find_or_add(ip, addr, NULL);
			c->last_ts = now_sec();
		}
		fclose(f);
	}
}

static void fill_client_info(const char *ip, uint8_t mac[6], char *name,
			     size_t namesz)
{
	mac[0] = mac[1] = mac[2] = mac[3] = mac[4] = mac[5] = 0;
	name[0] = '\0';
	for (uint32_t i = 0; i < g_client_count; i++) {
		if (!strcmp(g_clients[i].ip, ip)) {
			memcpy(mac, g_clients[i].mac, 6);
			snprintf(name, namesz, "%s", g_clients[i].name);
			return;
		}
	}
}

static bool is_lan_ip(const char *ip)
{
	return !strncmp(ip, "192.168.", 8) || !strncmp(ip, "10.", 3) ||
	       !strncmp(ip, "172.16.", 7);
}

static uint32_t hash_ct(const char *key)
{
	uint32_t h = 2166136261U;

	for (; *key; key++) {
		h ^= (unsigned char)*key;
		h *= 16777619U;
	}
	return h % AA_MAX_CT;
}

static bool rule_matches(const struct aa_record *r, const struct aa_rule *rule)
{
	const char *val = NULL;
	char buf[128];
	uint16_t lo = 0, hi = 0;
	uint8_t fam = 0, net[16] = {0}, addr[16] = {0}, pfx = 0;
	uint16_t now_min = aaudit_local_minute(r->ts);

	if (rule->end_min || rule->start_min) {
		if (!aaudit_time_in_window(now_min, rule->start_min, rule->end_min))
			return false;
	}
	switch (rule->field) {
	case ZAUDIT_RF_HOST:	val = r->host; break;
	case ZAUDIT_RF_EXTRA:	val = r->extra; break;
	case ZAUDIT_RF_MAC:
		snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
			 r->mac[0], r->mac[1], r->mac[2],
			 r->mac[3], r->mac[4], r->mac[5]);
		val = buf;
		break;
	case ZAUDIT_RF_IP:	val = r->ip[0] ? r->ip : r->peer; break;
	case ZAUDIT_RF_PROTO:	val = r->proto; break;
	case ZAUDIT_RF_ACTION:	val = r->action; break;
	case ZAUDIT_RF_L4:	val = r->l4; break;
	case ZAUDIT_RF_CLIENT:	val = r->client; break;
	default:		return false;
	}
	if (rule->match == ZAUDIT_RM_CIDR) {
		if (!aaudit_parse_cidr(rule->value, &fam, net, &pfx))
			return false;
		if (!val || inet_pton(fam, val, addr) != 1)
			return false;
		return aaudit_ip_in_cidr(fam, addr, net, pfx);
	}
	if (rule->match == ZAUDIT_RM_RANGE) {
		if (!aaudit_parse_port_range(rule->value, &lo, &hi))
			return false;
		return r->port >= lo && r->port <= hi;
	}
	if (!val)
		return false;
	if (rule->field == ZAUDIT_RF_MAC)
		return aaudit_str_match(val, rule->value, rule->match);
	return aaudit_str_match(val, rule->value, rule->match);
}

static void push_record(const struct aa_record *r)
{
	struct aa_record *slot;
	uint8_t sev = r->sev;
	char rule_name[AA_RULE_NAME_LEN] = "";
	bool whitelisted = false;

	for (uint32_t i = 0; i < g_rule_count; i++) {
		if (!rule_matches(r, &g_rules[i]))
			continue;
		g_rules[i].hits++;
		if (g_rules[i].whitelist) {
			whitelisted = true;
			break;
		}
		snprintf(rule_name, sizeof(rule_name), "%s", g_rules[i].name);
		if (g_rules[i].severity > sev)
			sev = g_rules[i].severity;
	}
	if (whitelisted)
		return;

	slot = &g_records[g_rec_head];
	*slot = *r;
	slot->sev = sev;
	snprintf(slot->rule, sizeof(slot->rule), "%s", rule_name);
	g_rec_head = (g_rec_head + 1U) % AA_MAX_REC;
	if (g_rec_count < AA_MAX_REC)
		g_rec_count++;
	g_rec_total++;

	if (sev > 0 && (now_sec() - g_last_alert_ts) >= g_cfg.alert_silence_sec) {
		char msg[AA_LOG_MSG_LEN];

		snprintf(msg, sizeof(msg), "%s %s %s:%u bytes=%" PRIu64 " hw=%u",
			 r->client[0] ? r->client : r->ip,
			 r->host[0] ? r->host : r->action,
			 r->proto, r->port, r->bytes, r->hw);
		add_log(sev, rule_name, r->host, msg);
		g_alert_count++;
		g_last_alert_ts = now_sec();
	}
}

static void make_record(uint64_t ts, const char *client_ip, const char *peer,
			const char *proto, const char *l4, uint16_t port,
			const char *action, const char *host, const char *extra,
			uint64_t bytes, uint32_t packs, uint8_t hw)
{
	struct aa_record r = {0};
	char name[64] = "";

	if (is_lan_ip(client_ip)) {
		snprintf(r.ip, sizeof(r.ip), "%s", client_ip);
		snprintf(r.peer, sizeof(r.peer), "%s", peer);
	} else {
		snprintf(r.ip, sizeof(r.ip), "%s", peer);
		snprintf(r.peer, sizeof(r.peer), "%s", client_ip);
		client_ip = peer;
	}
	fill_client_info(client_ip, r.mac, name, sizeof(name));
	if (name[0])
		snprintf(r.client, sizeof(r.client), "%s", name);
	else if (r.mac[0] || r.mac[5])
		snprintf(r.client, sizeof(r.client), "%02x:%02x:%02x:%02x:%02x:%02x",
			 r.mac[0], r.mac[1], r.mac[2], r.mac[3], r.mac[4], r.mac[5]);
	else
		snprintf(r.client, sizeof(r.client), "%s", client_ip);
	r.family = (uint8_t)(strchr(r.ip, ':') ? AF_INET6 : AF_INET);
	r.ts = ts;
	r.bytes = bytes;
	r.packs = packs;
	r.hw = hw;
	r.port = port;
	snprintf(r.proto, sizeof(r.proto), "%s", proto);
	snprintf(r.l4, sizeof(r.l4), "%s", l4);
	snprintf(r.action, sizeof(r.action), "%s", action);
	snprintf(r.host, sizeof(r.host), "%s",
		 host[0] ? host : (r.peer[0] ? r.peer : ""));
	snprintf(r.extra, sizeof(r.extra), "%s", extra);
	push_record(&r);
}

/* Parse a single dnsmasq --log-queries syslog line. */
static void handle_dns_line(char *line)
{
	char *p = line, *at, *from, *is;
	char qtype[16] = "A", host[AA_HOST_LEN] = "", ip[64] = "";

	at = strstr(p, "dnsmasq[");
	if (at)
		p = at;
	if ((at = strstr(p, "query["))) {
		p = at + 6;
		char *end = strchr(p, ']');

		if (!end)
			return;
		*end = '\0';
		snprintf(qtype, sizeof(qtype), "%s", p);
		p = end + 1;
		while (*p == ' ')
			p++;
		from = strstr(p, " from ");
		if (!from)
			return;
		*from = '\0';
		snprintf(host, sizeof(host), "%s", p);
		snprintf(ip, sizeof(ip), "%s", from + 6);
		/* strip trailing syslog/newline chars */
		char *nl = strpbrk(ip, " \r\n\t");
		if (nl)
			*nl = '\0';
		if (!g_cfg.log_dns)
			return;
		struct aa_dns_query *q = &g_dns[g_dns_head];

		q->ts = now_sec();
		snprintf(q->ip, sizeof(q->ip), "%s", ip);
		snprintf(q->host, sizeof(q->host), "%s", host);
		snprintf(q->qtype, sizeof(q->qtype), "%s", qtype);
		g_dns_head = (g_dns_head + 1U) % AA_MAX_DNS;
		if (g_dns_count < AA_MAX_DNS)
			g_dns_count++;
		g_dns_total++;
		make_record(q->ts, ip, "", "dns", "udp", 53, "query", host, qtype,
			    0, 1, 0);
		return;
	}
	if ((is = strstr(p, "reply ")) || (is = strstr(p, "cached "))) {
		int is_cached = (is[1] == 'a');
		char *sep = strstr(is + (is_cached ? 7 : 6), " is ");

		if (!sep)
			return;
		*sep = '\0';
		snprintf(host, sizeof(host), "%s", is + (is_cached ? 7 : 6));
		char *tail = sep + 4;
		char *sp = strpbrk(tail, " \r\n\t");
		if (sp)
			*sp = '\0';
		snprintf(ip, sizeof(ip), "%s", tail);
		if (ip[0] && strchr(ip, '.'))
			add_iphost(ip, host);
		return;
	}
}

static void dns_read_cb(struct uloop_fd *u, unsigned int events)
{
	ssize_t n;

	if (events & ULOOP_ERROR_CB) {
		uloop_fd_delete(u);
		close(u->fd);
		u->fd = -1;
		return;
	}
	while ((n = read(u->fd, g_dns_buf + g_dns_buf_len,
			 sizeof(g_dns_buf) - g_dns_buf_len - 1)) > 0) {
		char *cur, *nl;

		g_dns_buf_len += (size_t)n;
		g_dns_buf[g_dns_buf_len] = '\0';
		cur = g_dns_buf;
		while ((nl = strchr(cur, '\n'))) {
			*nl = '\0';
			handle_dns_line(cur);
			cur = nl + 1;
		}
		g_dns_buf_len = strlen(cur);
		if (g_dns_buf_len)
			memmove(g_dns_buf, cur, g_dns_buf_len);
		if (g_dns_buf_len >= sizeof(g_dns_buf) - 1) {
			g_dns_buf_len = 0;
			g_dns_buf[0] = '\0';
		}
	}
	if (n < 0 && (errno == EINTR || errno == EAGAIN))
		return;
	if (n == 0 || (n < 0 && errno != EAGAIN)) {
		uloop_fd_delete(u);
		close(u->fd);
		u->fd = -1;
	}
}

static void start_dns_reader(void)
{
	int fds[2];

	if (pipe(fds) < 0)
		return;
	g_logread_pid = fork();
	if (g_logread_pid < 0) {
		close(fds[0]);
		close(fds[1]);
		return;
	}
	if (g_logread_pid == 0) {
		close(fds[0]);
		dup2(fds[1], STDOUT_FILENO);
		close(fds[1]);
		execlp("logread", "logread", "-f", (char *)NULL);
		_exit(127);
	}
	close(fds[1]);
	fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL) | O_NONBLOCK);
	memset(&g_dns_fd, 0, sizeof(g_dns_fd));
	g_dns_fd.fd = fds[0];
	g_dns_fd.cb = dns_read_cb;
	uloop_fd_add(&g_dns_fd, ULOOP_READ);
}

static void scan_conntrack(struct uloop_timeout *t)
{
	FILE *f = fopen(AA_CONNTRACK, "r");
	char line[1024];
	uint64_t ts = now_sec();
	uint32_t cur_hw = 0;

	if (!f)
		return;
	g_ct_scans++;
	refresh_clients();
	for (uint32_t i = 0; i < g_client_count; i++) {
		g_clients[i].conns = 0;
		g_clients[i].hw_conns = 0;
		g_clients[i].bytes = 0;
	}
	while (fgets(line, sizeof(line), f)) {
		char src[64] = "", dst[64] = "", family[16] = "", proto[16] = "";
		char key[160] = "", work[1024];
		char *save = NULL, *tok;
		uint32_t sport = 0, dport = 0;
		uint64_t pkts = 0, bytes = 0;
		uint8_t hw = strstr(line, "OFFLOAD") ? 1U : 0U;

		snprintf(work, sizeof(work), "%s", line);
		tok = strtok_r(work, " \r\n", &save);
		if (!tok)
			continue;
		snprintf(family, sizeof(family), "%s", tok);
		tok = strtok_r(NULL, " \r\n", &save);	/* L3 number */
		tok = strtok_r(NULL, " \r\n", &save);	/* L4 protocol name */
		if (tok)
			snprintf(proto, sizeof(proto), "%s", tok);
		while ((tok = strtok_r(NULL, " \r\n", &save))) {
			if (!strncmp(tok, "src=", 4))
				snprintf(src, sizeof(src), "%s", tok + 4);
			else if (!strncmp(tok, "dst=", 4))
				snprintf(dst, sizeof(dst), "%s", tok + 4);
			else if (!strncmp(tok, "sport=", 6))
				sport = (uint32_t)strtoul(tok + 6, NULL, 10);
			else if (!strncmp(tok, "dport=", 6))
				dport = (uint32_t)strtoul(tok + 6, NULL, 10);
			else if (!strncmp(tok, "packets=", 8))
				pkts = strtoull(tok + 8, NULL, 10);
			else if (!strncmp(tok, "bytes=", 6))
				bytes = strtoull(tok + 6, NULL, 10);
		}
		if (!src[0] || !dst[0] || (!is_lan_ip(src) && !is_lan_ip(dst)))
			continue;
		if (hw)
			cur_hw++;
		snprintf(key, sizeof(key), "%s:%u->%s:%u/%s/%s",
			 src, sport, dst, dport, family, proto);
		uint32_t idx = hash_ct(key);
		struct aa_ct_entry *e = &g_ct[idx];
		uint64_t delta = 0;

		if (e->ts && e->bytes <= bytes)
			delta = bytes - e->bytes;
		e->bytes = bytes;
		e->packs = (uint32_t)pkts;
		e->hw = hw;
		e->ts = ts;
		const char *client_ip = is_lan_ip(src) ? src : dst;
		const char *peer = is_lan_ip(src) ? dst : src;
		struct aa_client *cl = client_find_or_add(client_ip, NULL, NULL);

		cl->conns++;
		if (hw)
			cl->hw_conns++;
		cl->bytes += delta;
		cl->last_ts = ts;
		if (!delta)
			continue;
		char host[AA_HOST_LEN] = "";
		uint16_t p = (uint16_t)(is_lan_ip(src) ? dport : sport);

		find_host_by_ip(peer, host, sizeof(host));
		if (!g_cfg.log_l4 && !host[0])
			continue;
		make_record(ts, client_ip, peer, proto, family, p,
			    hw ? "hw_offload" : "flow", host, "conntrack",
			    delta, (uint32_t)pkts, hw);
	}
	fclose(f);
	g_hw_flows = cur_hw;
	(void)t;
}

static int ubus_status(struct ubus_context *ctx, struct ubus_object *obj,
		       struct ubus_request_data *req, const char *method,
		       struct blob_attr *msg)
{
	blob_buf_init(&g_bb, 0);
	blobmsg_add_u8(&g_bb, "enabled", g_cfg.enabled ? 1 : 0);
	blobmsg_add_u64(&g_bb, "uptime", now_sec() - g_start_ts);
	blobmsg_add_u64(&g_bb, "records", g_rec_total);
	blobmsg_add_u64(&g_bb, "records_buffered", g_rec_count);
	blobmsg_add_u64(&g_bb, "records_dropped", g_rec_drop);
	blobmsg_add_u64(&g_bb, "dns_queries", g_dns_total);
	blobmsg_add_u64(&g_bb, "ct_scans", g_ct_scans);
	blobmsg_add_u32(&g_bb, "hw_flows", (uint32_t)g_hw_flows);
	blobmsg_add_u32(&g_bb, "clients", g_client_count);
	blobmsg_add_u32(&g_bb, "hosts", g_iphost_count);
	blobmsg_add_u32(&g_bb, "rules", g_rule_count);
	blobmsg_add_u32(&g_bb, "alerts", (uint32_t)g_alert_count);
	blobmsg_add_string(&g_bb, "device", "airoha-an7581");
	blobmsg_add_string(&g_bb, "backend", "dnsmasq+conntrack");
	{
		void *a = blobmsg_open_array(&g_bb, "sources");

		blobmsg_add_string(&g_bb, NULL, "dnsmasq.log-queries");
		blobmsg_add_string(&g_bb, NULL, "nf_conntrack");
		blobmsg_add_string(&g_bb, NULL, "dhcp.leases");
		blobmsg_close_array(&g_bb, a);
	}
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static int ubus_list(struct ubus_context *ctx, struct ubus_object *obj,
		     struct ubus_request_data *req, const char *method,
		     struct blob_attr *msg)
{
	struct blob_attr *tb[ARRAY_SIZE(g_list_policy)] = {};
	int limit = 100, offset = 0;
	uint64_t since = 0;
	const char *q = NULL, *mac = NULL, *proto = NULL, *action = NULL;
	int hw = -1;
	uint32_t seen = 0, out = 0;

	blobmsg_parse(g_list_policy, ARRAY_SIZE(g_list_policy), tb,
		      blob_data(msg), blob_len(msg));
	if (tb[AA_POLICY_LIMIT])
		limit = blobmsg_get_u32(tb[AA_POLICY_LIMIT]);
	if (tb[AA_POLICY_OFFSET])
		offset = blobmsg_get_u32(tb[AA_POLICY_OFFSET]);
	if (tb[AA_POLICY_SINCE])
		since = blobmsg_get_u64(tb[AA_POLICY_SINCE]);
	if (tb[AA_POLICY_Q])
		q = blobmsg_get_string(tb[AA_POLICY_Q]);
	if (tb[AA_POLICY_MAC])
		mac = blobmsg_get_string(tb[AA_POLICY_MAC]);
	if (tb[AA_POLICY_PROTO])
		proto = blobmsg_get_string(tb[AA_POLICY_PROTO]);
	if (tb[AA_POLICY_ACTION])
		action = blobmsg_get_string(tb[AA_POLICY_ACTION]);
	if (tb[AA_POLICY_HW])
		hw = blobmsg_get_u32(tb[AA_POLICY_HW]);
	if (limit < 1)
		limit = 1;
	if (limit > 512)
		limit = 512;
	if (offset < 0)
		offset = 0;

	blob_buf_init(&g_bb, 0);
	void *arr = blobmsg_open_array(&g_bb, "records");
	uint32_t n = g_rec_count < AA_MAX_REC ? g_rec_count : g_rec_total;
	uint32_t start = g_rec_total <= n ? 0 : g_rec_total - n;

	for (uint32_t i = 0; i < n && out < (uint32_t)limit; i++) {
		struct aa_record *r = &g_records[(start + i) % AA_MAX_REC];
		char macstr[20];

		if (r->ts < since)
			continue;
		snprintf(macstr, sizeof(macstr), "%02x:%02x:%02x:%02x:%02x:%02x",
			 r->mac[0], r->mac[1], r->mac[2],
			 r->mac[3], r->mac[4], r->mac[5]);
		if (q && !strcasestr(r->host, q) && !strcasestr(r->client, q) &&
		    !strcasestr(r->ip, q) && !strcasestr(r->peer, q))
			continue;
		if (mac && strcmp(macstr, mac))
			continue;
		if (proto && strcmp(r->proto, proto))
			continue;
		if (action && strcmp(r->action, action))
			continue;
		if (hw >= 0 && (int)r->hw != hw)
			continue;
		seen++;
		if (seen <= (uint32_t)offset)
			continue;
		void *e = blobmsg_open_table(&g_bb, NULL);

		blobmsg_add_u64(&g_bb, "ts", r->ts);
		blobmsg_add_u64(&g_bb, "bytes", r->bytes);
		blobmsg_add_u32(&g_bb, "packets", r->packs);
		blobmsg_add_u8(&g_bb, "hw", r->hw);
		blobmsg_add_u8(&g_bb, "severity", r->sev);
		blobmsg_add_u16(&g_bb, "port", r->port);
		blobmsg_add_string(&g_bb, "mac", macstr);
		blobmsg_add_string(&g_bb, "client", r->client);
		blobmsg_add_string(&g_bb, "ip", r->ip);
		blobmsg_add_string(&g_bb, "peer", r->peer);
		blobmsg_add_string(&g_bb, "host", r->host);
		blobmsg_add_string(&g_bb, "proto", r->proto);
		blobmsg_add_string(&g_bb, "l4", r->l4);
		blobmsg_add_string(&g_bb, "action", r->action);
		blobmsg_add_string(&g_bb, "rule", r->rule);
		blobmsg_close_table(&g_bb, e);
		out++;
	}
	blobmsg_close_array(&g_bb, arr);
	blobmsg_add_u32(&g_bb, "total", seen);
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static int ubus_summary(struct ubus_context *ctx, struct ubus_object *obj,
			struct ubus_request_data *req, const char *method,
			struct blob_attr *msg)
{
	uint64_t total_bytes = 0, dns_hits = 0, hw_hits = 0;
	uint32_t n = g_rec_count < AA_MAX_REC ? g_rec_count : g_rec_total;
	uint32_t start = g_rec_total <= n ? 0 : g_rec_total - n;

	for (uint32_t i = 0; i < n; i++) {
		struct aa_record *r = &g_records[(start + i) % AA_MAX_REC];

		total_bytes += r->bytes;
		if (!strcmp(r->proto, "dns"))
			dns_hits++;
		if (r->hw)
			hw_hits++;
	}
	blob_buf_init(&g_bb, 0);
	blobmsg_add_u64(&g_bb, "records", n);
	blobmsg_add_u64(&g_bb, "bytes", total_bytes);
	blobmsg_add_u64(&g_bb, "dns_queries", dns_hits);
	blobmsg_add_u64(&g_bb, "hw_records", hw_hits);
	blobmsg_add_u32(&g_bb, "clients", g_client_count);
	blobmsg_add_u32(&g_bb, "hosts", g_iphost_count);
	blobmsg_add_u32(&g_bb, "hw_flows", (uint32_t)g_hw_flows);
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static int ubus_clients(struct ubus_context *ctx, struct ubus_object *obj,
			struct ubus_request_data *req, const char *method,
			struct blob_attr *msg)
{
	blob_buf_init(&g_bb, 0);
	void *arr = blobmsg_open_array(&g_bb, "clients");

	for (uint32_t i = 0; i < g_client_count; i++) {
		struct aa_client *c = &g_clients[i];
		void *e = blobmsg_open_table(&g_bb, NULL);

		blobmsg_add_u64(&g_bb, "last_seen", c->last_ts);
		blobmsg_add_u64(&g_bb, "bytes", c->bytes);
		blobmsg_add_u32(&g_bb, "conns", c->conns);
		blobmsg_add_u32(&g_bb, "hw_conns", c->hw_conns);
		blobmsg_add_string(&g_bb, "ip", c->ip);
		blobmsg_add_string(&g_bb, "name", c->name);
		char macstr[20];
		snprintf(macstr, sizeof(macstr), "%02x:%02x:%02x:%02x:%02x:%02x",
			 c->mac[0], c->mac[1], c->mac[2],
			 c->mac[3], c->mac[4], c->mac[5]);
		blobmsg_add_string(&g_bb, "mac", macstr);
		blobmsg_close_table(&g_bb, e);
	}
	blobmsg_close_array(&g_bb, arr);
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static int ubus_domains(struct ubus_context *ctx, struct ubus_object *obj,
			struct ubus_request_data *req, const char *method,
			struct blob_attr *msg)
{
	blob_buf_init(&g_bb, 0);
	void *arr = blobmsg_open_array(&g_bb, "domains");
	uint32_t shown = 0;

	for (uint32_t i = 0; i < g_dns_count && shown < 200; i++) {
		struct aa_dns_query *q =
			&g_dns[(g_dns_head + AA_MAX_DNS - 1U - i) % AA_MAX_DNS];
		void *e = blobmsg_open_table(&g_bb, NULL);

		blobmsg_add_u64(&g_bb, "ts", q->ts);
		blobmsg_add_string(&g_bb, "host", q->host);
		blobmsg_add_string(&g_bb, "client", q->ip);
		blobmsg_add_string(&g_bb, "qtype", q->qtype);
		blobmsg_close_table(&g_bb, e);
		shown++;
	}
	blobmsg_close_array(&g_bb, arr);
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static int ubus_rules(struct ubus_context *ctx, struct ubus_object *obj,
		      struct ubus_request_data *req, const char *method,
		      struct blob_attr *msg)
{
	blob_buf_init(&g_bb, 0);
	void *arr = blobmsg_open_array(&g_bb, "rules");

	for (uint32_t i = 0; i < g_rule_count; i++) {
		struct aa_rule *r = &g_rules[i];
		void *e = blobmsg_open_table(&g_bb, NULL);

		blobmsg_add_u32(&g_bb, "hits", r->hits);
		blobmsg_add_u8(&g_bb, "whitelist", r->whitelist);
		blobmsg_add_u8(&g_bb, "severity", r->severity);
		blobmsg_add_string(&g_bb, "name", r->name);
		blobmsg_add_string(&g_bb, "value", r->value);
		blobmsg_close_table(&g_bb, e);
	}
	blobmsg_close_array(&g_bb, arr);
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static int ubus_logs(struct ubus_context *ctx, struct ubus_object *obj,
		     struct ubus_request_data *req, const char *method,
		     struct blob_attr *msg)
{
	blob_buf_init(&g_bb, 0);
	void *arr = blobmsg_open_array(&g_bb, "logs");

	for (uint32_t i = 0; i < g_log_count; i++) {
		struct aa_log *l =
			&g_logs[(g_log_head + AA_MAX_LOGS - 1U - i) % AA_MAX_LOGS];
		void *e = blobmsg_open_table(&g_bb, NULL);

		blobmsg_add_u64(&g_bb, "ts", l->ts);
		blobmsg_add_u8(&g_bb, "severity", l->sev);
		blobmsg_add_string(&g_bb, "rule", l->rule);
		blobmsg_add_string(&g_bb, "host", l->host);
		blobmsg_add_string(&g_bb, "message", l->msg);
		blobmsg_close_table(&g_bb, e);
	}
	blobmsg_close_array(&g_bb, arr);
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static int ubus_export(struct ubus_context *ctx, struct ubus_object *obj,
		       struct ubus_request_data *req, const char *method,
		       struct blob_attr *msg)
{
	struct blob_attr *tb[ARRAY_SIZE(g_export_policy)] = {};
	const char *format = "jsonl", *kind = "records";
	int limit = 256;
	uint64_t since = 0;
	char line[1024];

	blobmsg_parse(g_export_policy, ARRAY_SIZE(g_export_policy), tb,
		      blob_data(msg), blob_len(msg));
	if (tb[AA_POLICY_FORMAT])
		format = blobmsg_get_string(tb[AA_POLICY_FORMAT]);
	if (tb[AA_POLICY_KIND])
		kind = blobmsg_get_string(tb[AA_POLICY_KIND]);
	if (tb[AA_POLICY_LIMIT])
		limit = blobmsg_get_u32(tb[AA_POLICY_LIMIT]);
	if (tb[AA_POLICY_SINCE])
		since = blobmsg_get_u64(tb[AA_POLICY_SINCE]);
	if (limit < 1)
		limit = 1;
	if (limit > 512)
		limit = 512;

	blob_buf_init(&g_bb, 0);
	void *arr = blobmsg_open_array(&g_bb, "lines");
	bool csv = !strcmp(format, "csv");

	if (!strcmp(kind, "domains")) {
		for (uint32_t i = 0; i < g_dns_count && (int)i < limit; i++) {
			struct aa_dns_query *q =
				&g_dns[(g_dns_head + AA_MAX_DNS - 1U - i) % AA_MAX_DNS];
			char esc[AA_HOST_LEN * 6];

			if (q->ts < since)
				continue;
			aaudit_json_escape(q->host, esc, sizeof(esc));
			if (csv)
				snprintf(line, sizeof(line), "%" PRIu64 ",%s,%s,%s",
					 q->ts, q->ip, q->qtype, q->host);
			else
				snprintf(line, sizeof(line),
					 "{\"ts\":%" PRIu64 ",\"client\":\"%s\",\"qtype\":\"%s\",\"host\":\"%s\"}",
					 q->ts, q->ip, q->qtype, esc);
			blobmsg_add_string(&g_bb, NULL, line);
		}
	} else {
		uint32_t n = g_rec_count < AA_MAX_REC ? g_rec_count : g_rec_total;
		uint32_t start = g_rec_total <= n ? 0 : g_rec_total - n;

		for (uint32_t i = 0; i < n; i++) {
			struct aa_record *r = &g_records[(start + i) % AA_MAX_REC];
			char eh[AA_HOST_LEN * 6], ec[128];

			if (r->ts < since)
				continue;
			if (csv)
				snprintf(line, sizeof(line),
					 "%" PRIu64 ",%s,%s,%s,%s,%u,%" PRIu64 ",%u",
					 r->ts, r->client, r->ip, r->peer, r->host,
					 r->port, r->bytes, r->hw);
			else {
				aaudit_json_escape(r->host, eh, sizeof(eh));
				aaudit_json_escape(r->client, ec, sizeof(ec));
				snprintf(line, sizeof(line),
					 "{\"ts\":%" PRIu64 ",\"client\":\"%s\",\"ip\":\"%s\",\"peer\":\"%s\",\"host\":\"%s\",\"proto\":\"%s\",\"port\":%u,\"bytes\":%" PRIu64 ",\"hw\":%u,\"action\":\"%s\"}",
					 r->ts, ec, r->ip, r->peer, eh, r->proto,
					 r->port, r->bytes, r->hw, r->action);
			}
			blobmsg_add_string(&g_bb, NULL, line);
			if (--limit <= 0)
				break;
		}
	}
	blobmsg_close_array(&g_bb, arr);
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static int ubus_clear(struct ubus_context *ctx, struct ubus_object *obj,
		      struct ubus_request_data *req, const char *method,
		      struct blob_attr *msg)
{
	g_rec_head = g_rec_count = 0;
	g_dns_head = g_dns_count = 0;
	g_log_head = g_log_count = 0;
	memset(g_iphost, 0, sizeof(g_iphost));
	g_iphost_head = g_iphost_count = 0;
	blob_buf_init(&g_bb, 0);
	blobmsg_add_u8(&g_bb, "ok", 1);
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static void load_config(void)
{
	FILE *f = fopen(AA_UCI_PATH, "r");
	char line[1024];
	char sec_type[32] = "", sec_name[AA_RULE_NAME_LEN] = "";
	struct aa_rule cur = {0};
	bool in_rule = false;

	if (!f) {
		add_log(2, "config", "", "cannot open /etc/config/airoha_audit");
		return;
	}
	memset(g_rules, 0, sizeof(g_rules));
	g_rule_count = 0;
	while (fgets(line, sizeof(line), f)) {
		char *p = line, *q, *key, *val;

		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == '#' || *p == '\n' || *p == '\r' || !*p)
			continue;
		if (!strncmp(p, "config ", 7)) {
			if (in_rule && cur.name[0] && g_rule_count < AA_MAX_RULES)
				g_rules[g_rule_count++] = cur;
			memset(&cur, 0, sizeof(cur));
			in_rule = false;
			p += 7;
			q = strpbrk(p, " \t\r\n");
			if (q)
				*q = '\0';
			snprintf(sec_type, sizeof(sec_type), "%s", p);
			if (q) {
				p = q + 1;
				while (*p == ' ' || *p == '\t')
					p++;
				q = strpbrk(p, " \t\r\n'\"");
				if (q)
					*q = '\0';
				snprintf(sec_name, sizeof(sec_name), "%s", p);
			} else {
				sec_name[0] = '\0';
			}
			if (!strcmp(sec_type, "rule")) {
				in_rule = true;
				snprintf(cur.name, sizeof(cur.name), "%s", sec_name);
			}
			continue;
		}
		if (strncmp(p, "option ", 7))
			continue;
		p += 7;
		key = p;
		q = strpbrk(p, " \t");
		if (!q)
			continue;
		*q++ = '\0';
		while (*q == ' ' || *q == '\t')
			q++;
		val = q;
		if (*val == '\'')
			val++;
		q = strpbrk(val, "'\r\n");
		if (q)
			*q = '\0';
		if (!strcmp(sec_type, "audit")) {
			if (!strcmp(key, "enabled"))
				g_cfg.enabled = !strcmp(val, "1") || !strcasecmp(val, "true");
			else if (!strcmp(key, "log_dns"))
				g_cfg.log_dns = !strcmp(val, "1");
			else if (!strcmp(key, "log_l4"))
				g_cfg.log_l4 = !strcmp(val, "1");
			else if (!strcmp(key, "poll_interval_sec"))
				g_cfg.poll_sec = (uint32_t)strtoul(val, NULL, 10);
			else if (!strcmp(key, "dedup_window_sec"))
				g_cfg.dedup_sec = (uint32_t)strtoul(val, NULL, 10);
			else if (!strcmp(key, "max_records"))
				g_cfg.max_records = (uint32_t)strtoul(val, NULL, 10);
			else if (!strcmp(key, "syslog_enable"))
				g_cfg.syslog_enable = !strcmp(val, "1");
			else if (!strcmp(key, "alert_silence_sec"))
				g_cfg.alert_silence_sec = (uint32_t)strtoul(val, NULL, 10);
		} else if (in_rule) {
			if (!strcmp(key, "field")) {
				if (!strcmp(val, "host")) cur.field = ZAUDIT_RF_HOST;
				else if (!strcmp(val, "extra")) cur.field = ZAUDIT_RF_EXTRA;
				else if (!strcmp(val, "mac")) cur.field = ZAUDIT_RF_MAC;
				else if (!strcmp(val, "ip")) cur.field = ZAUDIT_RF_IP;
				else if (!strcmp(val, "proto")) cur.field = ZAUDIT_RF_PROTO;
				else if (!strcmp(val, "action")) cur.field = ZAUDIT_RF_ACTION;
				else if (!strcmp(val, "l4")) cur.field = ZAUDIT_RF_L4;
				else if (!strcmp(val, "port")) cur.field = ZAUDIT_RF_PORT;
				else if (!strcmp(val, "client")) cur.field = ZAUDIT_RF_CLIENT;
			} else if (!strcmp(key, "match")) {
				if (!strcmp(val, "contains")) cur.match = ZAUDIT_RM_CONTAINS;
				else if (!strcmp(val, "exact")) cur.match = ZAUDIT_RM_EXACT;
				else if (!strcmp(val, "prefix")) cur.match = ZAUDIT_RM_PREFIX;
				else if (!strcmp(val, "suffix")) cur.match = ZAUDIT_RM_SUFFIX;
				else if (!strcmp(val, "glob")) cur.match = ZAUDIT_RM_GLOB;
				else if (!strcmp(val, "cidr")) cur.match = ZAUDIT_RM_CIDR;
				else if (!strcmp(val, "range")) cur.match = ZAUDIT_RM_RANGE;
			} else if (!strcmp(key, "value")) {
				snprintf(cur.value, sizeof(cur.value), "%s", val);
			} else if (!strcmp(key, "whitelist")) {
				cur.whitelist = !strcmp(val, "1");
			} else if (!strcmp(key, "severity")) {
				cur.severity = !strcmp(val, "err") ? 2U :
					       (!strcmp(val, "warn") ? 1U : 0U);
			} else if (!strcmp(key, "time_window")) {
				aaudit_parse_time_window(val, &cur.start_min, &cur.end_min);
			}
		}
	}
	if (in_rule && cur.name[0] && g_rule_count < AA_MAX_RULES)
		g_rules[g_rule_count++] = cur;
	fclose(f);
	if (g_cfg.poll_sec < 1)
		g_cfg.poll_sec = 1;
	if (g_cfg.poll_sec > 300)
		g_cfg.poll_sec = 300;
	if (g_cfg.alert_silence_sec < 30)
		g_cfg.alert_silence_sec = 30;
}

static int ubus_reload(struct ubus_context *ctx, struct ubus_object *obj,
		       struct ubus_request_data *req, const char *method,
		       struct blob_attr *msg)
{
	load_config();
	uloop_timeout_set(&g_poll_timer, 100);
	blob_buf_init(&g_bb, 0);
	blobmsg_add_u8(&g_bb, "ok", 1);
	ubus_send_reply(ctx, req, g_bb.head);
	return 0;
}

static const struct ubus_method g_methods[] = {
	UBUS_METHOD_NOARG("status",  ubus_status),
	UBUS_METHOD("list",          ubus_list, g_list_policy),
	UBUS_METHOD_NOARG("summary", ubus_summary),
	UBUS_METHOD_NOARG("clients", ubus_clients),
	UBUS_METHOD_NOARG("domains", ubus_domains),
	UBUS_METHOD_NOARG("rules",   ubus_rules),
	UBUS_METHOD_NOARG("logs",    ubus_logs),
	UBUS_METHOD("export",        ubus_export, g_export_policy),
	UBUS_METHOD("clear",         ubus_clear, g_clear_policy),
	UBUS_METHOD_NOARG("reload",  ubus_reload),
};

static struct ubus_object_type g_obj_type =
	UBUS_OBJECT_TYPE("airoha.audit", g_methods);
static struct ubus_object g_obj = {
	.name = "airoha.audit",
	.type = &g_obj_type,
	.methods = g_methods,
	.n_methods = ARRAY_SIZE(g_methods),
};

static void sig_handler(int sig)
{
	g_quit = 1;
	uloop_end();
}

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "--disable")) {
		if (g_logread_pid > 0)
			kill(g_logread_pid, SIGTERM);
		return 0;
	}
	g_start_ts = now_sec();
	mkdir(AA_STATE_DIR, 0755);
	openlog("airoha-auditd", LOG_PID, LOG_DAEMON);
	load_config();
	if (argc > 1 && !strcmp(argv[1], "--debug")) {
		fprintf(stderr, "enabled=%d log_dns=%d poll=%u rules=%u\n",
			g_cfg.enabled ? 1 : 0, g_cfg.log_dns ? 1 : 0,
			g_cfg.poll_sec, g_rule_count);
		return 0;
	}
	if (!g_cfg.enabled)
		return 0;
	signal(SIGTERM, sig_handler);
	signal(SIGINT, sig_handler);
	signal(SIGPIPE, SIG_IGN);
	uloop_init();
	blob_buf_init(&g_bb, 0);
	g_ubus = ubus_connect(NULL);
	if (!g_ubus) {
		fprintf(stderr, "airoha-auditd: cannot connect to ubus\n");
		return 1;
	}
	ubus_add_uloop(g_ubus);
	ubus_add_object(g_ubus, &g_obj);
	start_dns_reader();
	g_poll_timer.cb = scan_conntrack;
	uloop_timeout_set(&g_poll_timer, 100);
	add_log(0, "system", "", "airoha-auditd started (dnsmasq+conntrack)");
	uloop_run();
	if (g_dns_fd.fd >= 0) {
		uloop_fd_delete(&g_dns_fd);
		close(g_dns_fd.fd);
	}
	if (g_logread_pid > 0) {
		kill(g_logread_pid, SIGTERM);
		waitpid(g_logread_pid, NULL, 0);
	}
	ubus_free(g_ubus);
	uloop_done();
	closelog();
	return g_quit ? 0 : 0;
}
