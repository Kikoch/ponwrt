'use strict';
'require view';
'require rpc';
'require uci';
'require ui';
'require poll';
'require form';

var callStatus = rpc.declare({ object: 'airoha.audit', method: 'status' });
var callSummary = rpc.declare({ object: 'airoha.audit', method: 'summary' });
var callList = rpc.declare({
	object: 'airoha.audit', method: 'list',
	params: [ 'limit', 'q', 'hw' ], expect: { records: [] }
});
var callDomains = rpc.declare({
	object: 'airoha.audit', method: 'domains', expect: { domains: [] }
});
var callClients = rpc.declare({
	object: 'airoha.audit', method: 'clients', expect: { clients: [] }
});
var callRules = rpc.declare({
	object: 'airoha.audit', method: 'rules', expect: { rules: [] }
});
var callLogs = rpc.declare({
	object: 'airoha.audit', method: 'logs', expect: { logs: [] }
});
var callExport = rpc.declare({
	object: 'airoha.audit', method: 'export',
	params: [ 'format', 'kind', 'limit' ], expect: { lines: [] }
});
var callClear = rpc.declare({ object: 'airoha.audit', method: 'clear' });
var callReload = rpc.declare({ object: 'airoha.audit', method: 'reload' });

function esc(s) {
	return String(s == null ? '' : s)
		.replace(/&/g, '&amp;').replace(/</g, '&lt;')
		.replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function fmtBytes(b) {
	var v = Number(b) || 0;
	if (v < 1024) return v + ' B';
	if (v < 1048576) return (v / 1024).toFixed(1) + ' KiB';
	if (v < 1073741824) return (v / 1048576).toFixed(2) + ' MiB';
	return (v / 1073741824).toFixed(2) + ' GiB';
}

function fmtTime(ts) {
	var d = new Date(Number(ts) * 1000);
	return isNaN(d.getTime()) ? '-' : d.toLocaleString();
}

function card(label, value) {
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title' }, [ label ]),
		E('div', { class: 'cbi-value-field', style: 'font-weight:600' }, [ String(value) ])
	]);
}

function table(headers, rows) {
	var thead = E('tr', {}, headers.map(function(h) { return E('th', {}, [ h ]); }));
	var tbody = E('tbody', {}, rows.map(function(r) {
		return E('tr', {}, r.map(function(c) { return E('td', {}, [ c ]); }));
	}));
	return E('table', { class: 'table' }, [ E('thead', {}, [ thead ]), tbody ]);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('airoha_audit'),
			callStatus(), callSummary(), callList({ limit: 120 }),
			callDomains(), callClients(), callRules(), callLogs()
		]);
	},

	render: function(data) {
		var cfg = data[0], status = data[1] || {}, summary = data[2] || {};
		var records = (data[3] && data[3].records) || [];
		var domains = (data[4] && data[4].domains) || [];
		var clients = (data[5] && data[5].clients) || [];
		var rules = (data[6] && data[6].rules) || [];
		var logs = (data[7] && data[7].logs) || [];

		var box = E('div', { class: 'container', id: 'airoha-audit-root' });
		box.appendChild(E('h2', {}, [ _('Airoha 网络行为审计') ]));
		box.appendChild(E('p', { class: 'cbi-help' }, [
			_('数据源：dnsmasq --log-queries + nf_conntrack + DHCP/ARP。仅观察不阻断；硬件卸载流绕过 CPU，因此卸载流无 TLS SNI / HTTP Host 记录。')
		]));

		var filter = E('div', { class: 'cbi-section', style: 'display:flex;gap:12px;align-items:center;flex-wrap:wrap' }, [
			E('label', {}, [ _('过滤域名 / 客户端 / IP') ]),
			E('input', { type: 'text', id: 'aa-q', placeholder: 'example.com', style: 'min-width:220px' }),
			E('label', {}, [ _('仅硬件卸载') ]),
			E('input', { type: 'checkbox', id: 'aa-hw' }),
			E('button', { class: 'btn', id: 'aa-refresh' }, [ _('刷新') ]),
			E('button', { class: 'btn', id: 'aa-clear' }, [ _('清空缓存') ]),
			E('button', { class: 'btn', id: 'aa-export' }, [ _('导出 JSONL') ])
		]);
		box.appendChild(filter);

		var stats = E('div', { class: 'cbi-section' }, [
			E('h3', {}, [ _('运行状态') ]),
			E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px' }, [
				card(_('启用'), status.enabled ? _('是') : _('否（UCI enabled=0）')),
				card(_('后端'), status.backend || 'dnsmasq+conntrack'),
				card(_('记录数'), (status.records || 0) + ' / ' + fmtBytes(summary.bytes || 0)),
				card(_('DNS 查询'), status.dns_queries || 0),
				card(_('当前 HW_OFFLOAD 流'), status.hw_flows || 0),
				card(_('客户端 / 域名'), (status.clients || 0) + ' / ' + (status.hosts || 0))
			])
		]);
		box.appendChild(stats);

		var recDiv = E('div', { class: 'cbi-section', id: 'aa-records' });
		box.appendChild(recDiv);

		var topGrid = E('div', { style: 'display:grid;grid-template-columns:1fr 1fr;gap:12px' }, [
			E('div', { class: 'cbi-section', id: 'aa-domains' }),
			E('div', { class: 'cbi-section', id: 'aa-clients' })
		]);
		box.appendChild(topGrid);

		box.appendChild(E('div', { class: 'cbi-section', id: 'aa-rules' }));
		box.appendChild(E('div', { class: 'cbi-section', id: 'aa-logs' }));

		function fillRecords(rows) {
			recDiv.innerHTML = '';
			recDiv.appendChild(E('h3', {}, [ _('最近审计记录') ]));
			var trs = rows.map(function(r) {
				return [
					fmtTime(r.ts),
					esc(r.client || r.ip),
					esc(r.host || r.peer),
					esc(r.proto) + '/' + esc(r.l4),
					String(r.port || ''),
					esc(r.action),
					fmtBytes(r.bytes),
					r.hw ? 'HW' : 'SW',
					esc(r.rule || '')
				];
			});
			recDiv.appendChild(table(
				[ _('时间'), _('客户端'), _('域名 / 对端'), _('协议'), _('端口'),
				  _('动作'), _('字节'), _('卸载'), _('命中规则') ], trs));
		}

		function fillOthers(d, c, r, l) {
			var dd = E('div', {}, [
				E('h3', {}, [ _('最近 DNS 域名') ]),
				table([ _('时间'), _('客户端'), _('类型'), _('域名') ],
					d.slice(0, 40).map(function(x) {
						return [ fmtTime(x.ts), esc(x.client), esc(x.qtype), esc(x.host) ];
					}))
			]);
			var cd = E('div', {}, [
				E('h3', {}, [ _('客户端') ]),
				table([ _('名称 / MAC'), _('IP'), _('连接数'), _('HW') ],
					c.slice(0, 40).map(function(x) {
						return [ esc(x.name || x.mac), esc(x.ip),
							String(x.conns || 0), String(x.hw_conns || 0) ];
					}))
			]);
			topGrid.children[0].innerHTML = '';
			topGrid.children[0].appendChild(dd);
			topGrid.children[1].innerHTML = '';
			topGrid.children[1].appendChild(cd);
			var rd = E('div', {}, [
				E('h3', {}, [ _('规则与命中') ]),
				r.length ? table([ _('规则'), _('匹配值'), _('命中'), _('白名单') ],
					r.map(function(x) {
						return [ esc(x.name), esc(x.value), String(x.hits || 0),
							x.whitelist ? _('是') : '' ];
					})) : E('p', { class: 'cbi-help' }, [ _('未配置规则') ])
			]);
			document.getElementById('aa-rules').innerHTML = '';
			document.getElementById('aa-rules').appendChild(rd);
			var ld = E('div', {}, [
				E('h3', {}, [ _('告警日志') ]),
				l.length ? table([ _('时间'), _('级别'), _('规则'), _('信息') ],
					l.slice(0, 30).map(function(x) {
						return [ fmtTime(x.ts), String(x.severity),
							esc(x.rule), esc(x.message) ];
					})) : E('p', { class: 'cbi-help' }, [ _('无告警') ])
			]);
			document.getElementById('aa-logs').innerHTML = '';
			document.getElementById('aa-logs').appendChild(ld);
		}

		fillRecords(records);
		fillOthers(domains, clients, rules, logs);

		var qEl = document.getElementById('aa-q');
		var hwEl = document.getElementById('aa-hw');
		function refresh() {
			var opts = { limit: 120 };
			if (qEl.value) opts.q = qEl.value;
			if (hwEl.checked) opts.hw = 1;
			Promise.all([ callStatus(), callList(opts), callDomains(),
				callClients(), callRules(), callLogs() ]).then(function(res) {
				var st = res[0] || {};
				var s = document.getElementById('airoha-audit-root')
					.querySelectorAll('.cbi-value-field');
				if (s.length >= 6) {
					s[0].textContent = st.enabled ? _('是') : _('否（UCI enabled=0）');
					s[2].textContent = (st.records || 0) + ' 条';
					s[3].textContent = String(st.dns_queries || 0);
					s[4].textContent = String(st.hw_flows || 0);
					s[5].textContent = (st.clients || 0) + ' / ' + (st.hosts || 0);
				}
				fillRecords((res[1] && res[1].records) || []);
				fillOthers((res[2] && res[2].domains) || [],
					(res[3] && res[3].clients) || [],
					(res[4] && res[4].rules) || [],
					(res[5] && res[5].logs) || []);
			});
		}
		document.getElementById('aa-refresh').onclick = refresh;
		qEl.oninput = refresh;
		hwEl.onchange = refresh;
		document.getElementById('aa-clear').onclick = function() {
			callClear().then(refresh);
		};
		document.getElementById('aa-export').onclick = function() {
			callExport({ format: 'jsonl', kind: 'records', limit: 512 })
				.then(function(res) {
					var blob = new Blob([ ((res && res.lines) || []).join('\n') + '\n' ],
						{ type: 'application/x-ndjson' });
					var a = document.createElement('a');
					a.href = URL.createObjectURL(blob);
					a.download = 'airoha-audit.jsonl';
					a.click();
					URL.revokeObjectURL(a.href);
				});
		};
		poll.add(refresh, 5);

		var m, s, o;
		m = new form.Map('airoha_audit', _('审计配置'));
		s = m.section(form.TypedSection, 'audit', _('全局选项'));
		s.anonymous = true;
		o = s.option(form.Flag, 'enabled', _('启用审计'));
		o.default = '0';
		o.description = _('启用后会临时打开 dnsmasq --log-queries 并记录 conntrack 增量；关闭时自动还原。');
		o = s.option(form.Flag, 'log_dns', _('记录 DNS 查询'));
		o.default = '1';
		o = s.option(form.Flag, 'log_l4', _('记录 L4 流量增量'));
		o.default = '1';
		o = s.option(form.Value, 'poll_interval_sec', _('conntrack 扫描间隔（秒）'));
		o.default = '5';
		o.datatype = 'range(1,300)';
		o = s.option(form.Flag, 'syslog_enable', _('告警写入 syslog'));
		o.default = '0';
		o = s.option(form.Value, 'alert_silence_sec', _('告警静默间隔（秒）'));
		o.default = '300';
		o.datatype = 'range(30,3600)';
		o = s.option(form.Button, '_reload', _('立即重载守护进程'));
		o.inputstyle = 'action';
		o.onclick = function() { callReload().then(refresh); };

		box.appendChild(m.render());
		return box;
	}
});
