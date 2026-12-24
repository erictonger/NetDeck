import tls from 'node:tls';
import {mkdir, writeFile} from 'node:fs/promises';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {terminal, diagnostic, speed} from './network.js';
import {detectEgress} from './egress.js';
import {dnsCompare, envProxy, hasProxyConfig, normalizeHost} from './proxy.js';

const VERSION = '1.1.0';
const safe = (fn) => Promise.resolve().then(fn).catch(e => ({ok: false, error: e.message || String(e)}));

export function certInfo(hostname, timeout = 6000) {
  return new Promise(resolve => {
    let settled = false;
    const done = value => { if (!settled) { settled = true; resolve(value); } };
    const socket = tls.connect({host: hostname, port: 443, servername: hostname, timeout, rejectUnauthorized: false}, () => {
      const cert = socket.getPeerCertificate();
      const protocol = socket.getProtocol();
      const authorized = socket.authorized;
      const authError = socket.authorizationError ? String(socket.authorizationError.code || socket.authorizationError) : null;
      socket.end();
      if (!cert || !cert.subject) return done({ok: false, error: '未取得 TLS 证书（目标可能未开放 443）'});
      const daysLeft = Math.ceil((new Date(cert.valid_to).getTime() - Date.now()) / 86400000);
      done({
        ok: true,
        subject: cert.subject.CN || '',
        issuer: cert.issuer?.O || cert.issuer?.CN || '',
        validFrom: cert.valid_from,
        validTo: cert.valid_to,
        daysLeft,
        protocol,
        authorized,
        authError
      });
    });
    socket.on('error', e => done({ok: false, error: e.message}));
    socket.on('timeout', () => { socket.destroy(); done({ok: false, error: 'TLS 握手超时'}); });
  });
}

export function parsePing(out) {
  const loss = /(\d+(?:\.\d+)?)%\s*packet loss/i.exec(out || '');
  const avg = /(?:rtt|round-trip)[^=\n]*=\s*[\d.]+\/([\d.]+)\//i.exec(out || '');
  return {lossPercent: loss ? Number(loss[1]) : null, avgMs: avg ? Number(avg[1]) : null};
}

export function parseCurlCode(out) {
  const m = /HTTP\/[\d.]+\s+(\d{3})/.exec(out || '');
  return m ? Number(m[1]) : null;
}

export function deriveFindings(data) {
  const findings = [];
  const add = (severity, title, detail) => findings.push({severity, title, detail});

  const e4 = data.egress?.ipv4?.ip;
  const e6 = data.egress?.ipv6?.ip;
  if (!e4 && !e6) add('warn', '未获取到公网出口地址', '多个查询源均未返回有效结果，可能是网络受限或查询服务暂时不可用。');

  const ping = data.checks?.ping;
  if (ping && ping.ok === false) {
    add('warn', 'ping 探测未成功', (ping.error || '未知原因') + '。部分网络会禁止 ICMP，因此 ping 失败不代表 HTTP 服务不可用。');
  } else if (ping?.out) {
    const stats = parsePing(ping.out);
    if (stats.lossPercent !== null && stats.lossPercent > 0) {
      add(stats.lossPercent >= 10 ? 'risk' : 'warn', '到目标存在丢包', '丢包率 ' + stats.lossPercent + '%' + (stats.avgMs !== null ? '，平均延迟 ' + stats.avgMs + ' ms' : '') + '。');
    }
    if (stats.avgMs !== null && stats.avgMs > 200) add('warn', '目标延迟偏高', '平均 RTT ' + stats.avgMs + ' ms，可能影响接口与页面响应。');
  }

  const curl = data.checks?.curl;
  if (curl?.out) {
    const code = parseCurlCode(curl.out);
    const total = /总计\s*([\d.]+)s/.exec(curl.out);
    if (code && code >= 500) add('risk', '目标返回 HTTP ' + code, '服务端或中间代理返回 5xx，应优先检查目标服务状态。');
    else if (code && code >= 400) add('warn', '目标返回 HTTP ' + code, 'HEAD 请求被拒绝或资源不存在；403/405 也可能是站点限制 HEAD，建议用浏览器或 GET 复核。');
    if (total && Number(total[1]) > 2) add('warn', 'HTTP 总耗时较长', '本次请求总计 ' + total[1] + ' 秒。');
  } else if (curl && curl.ok === false) {
    add('risk', 'curl 请求失败', curl.error || '无法建立 HTTP(S) 连接。');
  }

  const cert = data.checks?.cert;
  if (cert?.ok) {
    if (!cert.authorized) add('risk', 'TLS 证书不受信任', cert.authError || '证书链或主机名校验失败。');
    if (cert.daysLeft <= 14) add('risk', '证书即将到期', '剩余 ' + cert.daysLeft + ' 天，到期时间 ' + cert.validTo + '。');
    else if (cert.daysLeft <= 30) add('warn', '证书将在 30 天内到期', '剩余 ' + cert.daysLeft + ' 天。');
  } else if (cert && cert.ok === false) {
    add('warn', '未完成 TLS 证书检查', cert.error || '无法获取证书。');
  }

  if (data.dns && data.dns.consistent === false) {
    add('warn', '不同 DNS 解析器返回地址不同', '公共 CDN 常会按解析器位置就近调度，差异不一定是故障；若同一内网域名在各解析器结果应一致却不同，则需排查 Split-Horizon DNS 或解析劫持。详见 DNS 对比表。');
  }

  if (data.speed?.download && data.speed.download.mbps < 5) {
    add('warn', '下载速率偏低', 'Cloudflare 单连接测速为 ' + data.speed.download.mbps + ' Mbps，可使用中科大节点复测确认。');
  }

  if (!findings.length) add('ok', '未发现明显异常', '出口、DNS、连通性与证书检查均未触发风险规则；本结论仅代表本次采样。');
  const level = findings.some(f => f.severity === 'risk') ? 'risk' : findings.some(f => f.severity === 'warn') ? 'warn' : 'ok';
  const summary = {
    risk: '本次检测发现需要优先处理的风险项。',
    warn: '本次检测发现若干需要关注的异常或不确定项。',
    ok: '本次检测的关键链路未发现明显异常。'
  }[level];
  return {level, summary, findings};
}

export async function buildReport(input = {}) {
  const target = normalizeHost(input.target || '');
  const includeSpeed = Boolean(input.includeSpeed);
  const issue = String(input.issue || '').slice(0, 2000);
  const [device, egress, dns] = await Promise.all([
    safe(() => terminal()),
    safe(() => detectEgress()),
    safe(() => dnsCompare(target.hostname))
  ]);
  const checks = {
    ping: await safe(() => diagnostic({tool: 'ping', target: target.hostname})),
    dig: await safe(() => diagnostic({tool: 'dig', target: target.hostname, type: 'A'})),
    curl: await safe(() => diagnostic({tool: 'curl', target: target.url})),
    cert: await safe(() => certInfo(target.hostname))
  };
  let speedResult = null;
  if (includeSpeed) {
    const [latency, download, upload] = await Promise.all([
      safe(() => speed('latency')), safe(() => speed('download')), safe(() => speed('upload'))
    ]);
    speedResult = {latency, download, upload};
  }
  const report = {
    version: VERSION,
    generatedAt: new Date().toISOString(),
    mode: 'internal',
    request: {raw: String(input.target || ''), hostname: target.hostname, url: target.url, issue, includeSpeed},
    device: device && !device.__failed ? device : {system: '未知', hostname: '', interfaces: [], error: device.error},
    egress: egress && !egress.__failed ? egress : {error: egress.error},
    dns: dns && !dns.__failed ? dns : {hostname: target.hostname, error: dns.error, resolvers: []},
    checks,
    speed: speedResult,
    proxyEnv: envProxy()
  };
  report.conclusion = deriveFindings(report);
  return report;
}

const PRIVATE_PATTERNS = [
  /\b(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g,
  /\b192\.168\.\d{1,3}\.\d{1,3}\b/g,
  /\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b/g,
  /\b169\.254\.\d{1,3}\.\d{1,3}\b/g,
  /\bfe80:[0-9a-f:]+\b/gi,
  /\b(?:::1|fc[0-9a-f]{2}:[0-9a-f:]+|fd[0-9a-f]{2}:[0-9a-f:]+)\b/gi
];

export function redactText(value) {
  let text = String(value ?? '');
  text = text.replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s@]+@/gi, '$1[已脱敏凭据]@');
  for (const re of PRIVATE_PATTERNS) text = text.replace(re, '[内网地址已脱敏]');
  return text;
}

function sanitize(value) {
  if (typeof value === 'string') return redactText(value);
  if (Array.isArray(value)) return value.map(sanitize);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [key, val] of Object.entries(value)) out[key] = sanitize(val);
    return out;
  }
  return value;
}

export function redactForPublic(report) {
  const copy = JSON.parse(JSON.stringify(report));
  copy.mode = 'public';
  copy.device.hostname = '[已隐藏]';
  copy.device.interfaces = [];
  copy.proxyEnv = {configured: Object.keys(report.proxyEnv || {}).length > 0 || hasProxyConfig()};
  return sanitize(copy);
}

export function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]));
}

function fmtTime(iso) {
  try { return new Date(iso).toLocaleString('zh-CN', {hour12: false}); } catch { return iso || ''; }
}

function rawBlock(title, result) {
  if (!result) return '';
  const body = result.ok === false && !result.out ? (result.error || '执行失败') : [result.out, result.error].filter(Boolean).join('\n');
  return `<details class="rawbox"${result.ok === false ? ' open' : ''}><summary>${escapeHtml(title)}${result.ok === false ? ' · 未成功' : ''}</summary><pre>${escapeHtml(body || '无输出')}</pre></details>`;
}

function metric(label, value, hint = '') {
  return `<div class="metric"><label>${escapeHtml(label)}</label><strong>${escapeHtml(value)}</strong>${hint ? `<span>${escapeHtml(hint)}</span>` : ''}</div>`;
}

export function renderReportHtml(r) {
  const c = r.conclusion || {level: 'ok', summary: '', findings: []};
  const levelText = {risk: '存在风险', warn: '需要关注', ok: '整体正常'}[c.level] || '已完成';
  const e4 = r.egress?.ipv4;
  const e6 = r.egress?.ipv6;
  const pingStats = r.checks?.ping?.out ? parsePing(r.checks.ping.out) : {};
  const curlCode = r.checks?.curl?.out ? parseCurlCode(r.checks.curl.out) : null;
  const cert = r.checks?.cert || {};
  const dnsRows = (r.dns?.resolvers || []).map(x => `<tr><td>${escapeHtml(x.resolver)}</td><td>${x.ok ? escapeHtml(x.addresses.join(', ') || '无 A 记录') : escapeHtml(x.error || '查询失败')}</td></tr>`).join('');
  const findings = c.findings.map(f => `<li class="f-${f.severity}"><b>${escapeHtml(f.title)}</b><p>${escapeHtml(f.detail)}</p></li>`).join('');
  const speed = r.speed || {};
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetDeck 诊断报告 · ${escapeHtml(r.request?.hostname || '')}</title>
<style>
:root{--ink:#172f4a;--muted:#64778b;--line:#dfe8ef;--brand:#126f6d;--bg:#f2f5fa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.6 system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
.wrap{max-width:1080px;margin:auto;padding:32px 22px 56px}
header.top{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;border-bottom:3px solid var(--brand);padding-bottom:18px;margin-bottom:22px}
h1{font-size:26px;margin:4px 0}h2{font-size:17px;margin:0 0 12px}label.k{font:700 11px ui-monospace,monospace;letter-spacing:1.4px;color:var(--brand)}
.badge{display:inline-block;border-radius:999px;padding:4px 12px;font-size:12px;font-weight:700;white-space:nowrap}.b-risk{background:#fde8e8;color:#9b1c1c}.b-warn{background:#fff1dc;color:#8b5000}.b-ok{background:#dff5ec;color:#116147}.b-mode{background:#e7eefc;color:#234a8f}
.card{background:#fff;border:1px solid var(--line);border-radius:14px;padding:20px 22px;margin-bottom:18px;box-shadow:0 3px 12px #132c400d}
.banner{display:flex;gap:14px;align-items:center;border-radius:12px;padding:16px 18px;margin-bottom:18px;background:#fff;border:1px solid var(--line)}
.banner .dot{width:12px;height:12px;border-radius:50%;flex:none}.dot-risk{background:#dc2626}.dot-warn{background:#d97706}.dot-ok{background:#059669}
.findings{list-style:none;margin:0;padding:0;display:grid;gap:10px}.findings li{border-left:4px solid #94a3b8;background:#f8fafc;border-radius:8px;padding:11px 14px}.findings li p{margin:3px 0 0;color:var(--muted)}
.f-risk{border-left-color:#dc2626!important;background:#fef6f6!important}.f-warn{border-left-color:#d97706!important;background:#fffaf1!important}.f-ok{border-left-color:#059669!important;background:#f3fbf7!important}
.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.metric{background:#f5f8fb;border-radius:10px;padding:12px 14px;min-width:0}.metric label{font-size:12px;color:var(--muted)}.metric strong{display:block;font:700 20px ui-monospace,monospace;margin-top:2px;overflow-wrap:anywhere}.metric span{font-size:11px;color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:600;background:#f8fafc}
.rawbox{margin-top:12px}.rawbox summary{cursor:pointer;font-weight:600;color:var(--brand)}pre{background:#102a3a;color:#d7eae7;border-radius:10px;padding:14px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.55 ui-monospace,Menlo,monospace;margin:10px 0 0}
.meta{color:var(--muted);font-size:12px;margin-top:4px}footer{color:var(--muted);font-size:12px;text-align:center;margin-top:26px}
@media(max-width:760px){.metrics{grid-template-columns:1fr 1fr}header.top{flex-direction:column}}
</style></head>
<body><div class="wrap">
<header class="top"><div><label class="k">NETDECK NETWORK REPORT</label><h1>网络诊断报告</h1><div class="meta">目标：${escapeHtml(r.request?.hostname || '')}　·　生成时间：${fmtTime(r.generatedAt)}　·　${escapeHtml(r.device?.system || '')}</div>${r.request?.issue ? `<div class="meta">问题描述：${escapeHtml(r.request.issue)}</div>` : ''}</div><div><span class="badge b-mode">${r.mode === 'public' ? '客户外发版（已脱敏）' : '内部完整版'}</span><br><br><span class="badge b-${c.level}">${levelText}</span></div></header>
<div class="banner"><span class="dot dot-${c.level}"></span><div><b>${escapeHtml(c.summary)}</b><div class="meta">结论由本次采集的规则自动生成，仅代表采样时刻的网络状态。</div></div></div>
<section class="card"><h2>关键发现与结论</h2><ul class="findings">${findings || '<li><b>无</b></li>'}</ul></section>
<section class="card"><h2>关键指标</h2><div class="metrics">
${metric('公网 IPv4', e4?.ip || '未获取', e4?.geo?.location || '')}
${metric('公网 IPv6', e6?.ip || '未获取', e6?.geo?.asn || '')}
${metric('Ping 平均', pingStats.avgMs !== null && pingStats.avgMs !== undefined ? pingStats.avgMs + ' ms' : '—', pingStats.lossPercent !== null && pingStats.lossPercent !== undefined ? '丢包 ' + pingStats.lossPercent + '%' : '')}
${metric('HTTP 状态', curlCode ? String(curlCode) : '—', 'HEAD / 响应头采样')}
${metric('TLS 有效期', cert.daysLeft !== undefined && cert.daysLeft !== null ? cert.daysLeft + ' 天' : '—', cert.issuer || cert.error || '')}
${metric('DNS 一致性', r.dns?.consistent === false ? '不一致' : '基本一致', (r.dns?.resolvers || []).filter(x => x.ok).length + ' 个解析器可用')}
${metric('下载速率', speed.download?.mbps ? speed.download.mbps + ' Mbps' : '未测量', 'Cloudflare 单连接')}
${metric('上传速率', speed.upload?.mbps ? speed.upload.mbps + ' Mbps' : '未测量', 'Cloudflare 单连接')}
</div></section>
<section class="card"><h2>出口与归属</h2><table>
<tr><th>项目</th><th>结果</th></tr>
<tr><td>IPv4 出口</td><td>${escapeHtml(e4?.ip || '未获取')}${e4?.geo ? '　' + escapeHtml(e4.geo.location) + '　' + escapeHtml(e4.geo.isp) : ''}</td></tr>
<tr><td>IPv6 出口</td><td>${escapeHtml(e6?.ip || '未获取')}${e6?.geo ? '　' + escapeHtml(e6.geo.location) + '　' + escapeHtml(e6.geo.isp) : ''}</td></tr>
<tr><td>本机系统</td><td>${escapeHtml(r.device?.system || '')}${r.mode !== 'public' ? '　主机名：' + escapeHtml(r.device?.hostname || '') : ''}</td></tr>
</table></section>
<section class="card"><h2>DNS 解析对比</h2><table><tr><th>解析器</th><th>A 记录 / 错误</th></tr>${dnsRows || '<tr><td colspan="2">未执行</td></tr>'}</table></section>
<section class="card"><h2>原始诊断证据</h2>
${rawBlock('Ping（4 次 ICMP）', r.checks?.ping)}
${rawBlock('Dig A 记录', r.checks?.dig)}
${rawBlock('Curl 响应头与分阶段耗时', r.checks?.curl)}
${rawBlock('TLS 证书', cert.ok ? {ok: true, out: `Subject: ${cert.subject}\nIssuer: ${cert.issuer}\nValid: ${cert.validFrom} → ${cert.validTo}\nProtocol: ${cert.protocol}\nTrusted: ${cert.authorized ? 'yes' : 'no (' + cert.authError + ')'}`} : cert)}
</section>
<footer>由 NetDeck ${escapeHtml(r.version || VERSION)} 生成 · 数据仅用于本次网络诊断 · https://github.com/erictonger/NetDeck</footer>
</div></body></html>`;
}

const reportsDir = join(dirname(fileURLToPath(import.meta.url)), 'reports');

export async function saveReport(report, html) {
  await mkdir(reportsDir, {recursive: true});
  const d = new Date();
  const pad = n => String(n).padStart(2, '0');
  const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  const slug = (report.request?.hostname || 'report').replace(/[^a-z0-9]+/gi, '-').toLowerCase().replace(/^-+|-+$/g, '').slice(0, 60) || 'report';
  const base = `netdeck-${stamp}-${slug}`;
  const htmlName = base + '.html';
  const jsonName = base + '.json';
  await writeFile(join(reportsDir, htmlName), html, 'utf8');
  await writeFile(join(reportsDir, jsonName), JSON.stringify(report, null, 2), 'utf8');
  return {htmlName, jsonName, htmlUrl: '/report-file/' + htmlName};
}
