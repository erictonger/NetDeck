import os from 'node:os';
import net from 'node:net';
import dns from 'node:dns/promises';
import {run, curl} from './network.js';

const PROXY_KEYS = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'];

// 隐藏代理 URL 中可能存在的用户名/密码，避免凭据进入报告或日志。
export function maskProxyValue(value) {
  return String(value || '').replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/i, '$1[已脱敏凭据]@');
}

export function envProxy(env = process.env) {
  const out = {};
  for (const key of PROXY_KEYS) {
    if (env[key]) out[key] = maskProxyValue(env[key]);
  }
  return out;
}

export function hasProxyConfig(env = process.env) {
  return PROXY_KEYS.some(k => /proxy/i.test(k) && !/no_proxy/i.test(k) && Boolean(env[k]));
}

export function parseScutil(text) {
  const out = {};
  for (const line of String(text || '').split('\n')) {
    const m = line.match(/^\s*([A-Za-z0-9]+)\s*:\s*(.*)$/);
    if (m) out[m[1]] = m[2].trim();
  }
  return out;
}

function endpoint(host, port) {
  return host ? host + (port ? ':' + port : '') : null;
}

export async function systemProxy() {
  const platform = os.platform();
  if (platform === 'darwin') {
    const r = await run('scutil', ['--proxy'], 5000);
    if (!r.ok) return {available: false, platform: 'macOS', error: r.error};
    const s = parseScutil(r.out);
    return {
      available: true, platform: 'macOS',
      http: s.HTTPEnable === '1' ? endpoint(s.HTTPProxy, s.HTTPPort) : null,
      https: s.HTTPSEnable === '1' ? endpoint(s.HTTPSProxy, s.HTTPSPort) : null,
      socks: s.SOCKSEnable === '1' ? endpoint(s.SOCKSProxy, s.SOCKSPort) : null,
      pac: s.ProxyAutoConfigEnable === '1' ? s.ProxyAutoConfigURLString || null : null
    };
  }
  if (platform === 'win32') {
    const r = await run('reg', ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'], 5000);
    if (!r.ok) return {available: false, platform: 'Windows', error: r.error};
    const enabled = /ProxyEnable\s+REG_DWORD\s+0x1/i.test(r.out);
    const server = r.out.match(/ProxyServer\s+REG_SZ\s+(.+)/i)?.[1]?.trim() || null;
    const pac = r.out.match(/AutoConfigURL\s+REG_SZ\s+(.+)/i)?.[1]?.trim() || null;
    return {available: true, platform: 'Windows', http: enabled ? server : null, https: enabled ? server : null, socks: null, pac};
  }
  return {available: false, platform: platform || 'linux', note: 'Linux 请同时检查桌面环境代理与 /etc/environment'};
}

export function normalizeHost(input) {
  const raw = String(input || '').trim();
  if (!raw) throw Error('请输入要诊断的域名或 URL');
  let url;
  try {
    url = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : 'https://' + raw);
  } catch {
    throw Error('目标格式不正确：' + raw);
  }
  if (!['http:', 'https:'].includes(url.protocol)) throw Error('只支持 HTTP(S) 目标');
  return {hostname: url.hostname, url: url.href};
}

async function resolveSystem(hostname) {
  try {
    const addresses = await dns.resolve4(hostname);
    return {resolver: '系统解析器', ok: true, addresses};
  } catch (e) {
    return {resolver: '系统解析器', ok: false, addresses: [], error: e.code || e.message};
  }
}

async function resolveDoH(hostname, name, url) {
  const r = await curl(['-f', '-H', 'accept: application/dns-json', url + '?name=' + encodeURIComponent(hostname) + '&type=A'], 6500);
  try {
    const json = JSON.parse(r.out);
    const addresses = (json.Answer || []).filter(a => a.type === 1).map(a => a.data);
    return {resolver: name, ok: json.Status === 0, addresses, status: json.Status, error: json.Status === 0 ? null : 'DNS 返回状态 ' + json.Status};
  } catch {
    return {resolver: name, ok: false, addresses: [], error: r.error || 'DoH 响应无法解析'};
  }
}

export async function dnsCompare(hostname) {
  const [system, cloudflare, google, alidns] = await Promise.all([
    resolveSystem(hostname),
    resolveDoH(hostname, 'Cloudflare DoH', 'https://cloudflare-dns.com/dns-query'),
    resolveDoH(hostname, 'Google DoH', 'https://dns.google/resolve'),
    resolveDoH(hostname, '阿里 DoH', 'https://dns.alidns.com/resolve')
  ]);
  const sets = [system, cloudflare, google, alidns].filter(x => x.ok && x.addresses.length)
    .map(x => x.addresses.slice().sort().join(','));
  const unique = new Set(sets);
  return {hostname, resolvers: [system, cloudflare, google, alidns], consistent: unique.size <= 1};
}

async function egressVia(mode) {
  const args = mode === 'direct' ? ['-f', '--noproxy', '*', 'https://api.ipify.org'] : ['-f', 'https://api.ipify.org'];
  const r = await curl(args, 6500);
  const ip = (r.out || '').split('\n')[0].trim();
  return {mode, ip: /^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-f:]+$/i.test(ip) ? ip : null, error: r.error};
}

export async function pathComparison() {
  const [viaEnv, direct] = await Promise.all([egressVia('env'), egressVia('direct')]);
  return {
    envProxyEgress: viaEnv.ip,
    directEgress: direct.ip,
    envError: viaEnv.error,
    directError: direct.error,
    different: Boolean(viaEnv.ip && direct.ip && viaEnv.ip !== direct.ip)
  };
}

function sameEgressPool(a, b) {
  if (!a || !b) return false;
  if (net.isIPv4(a) && net.isIPv4(b)) return a.split('.').slice(0, 3).join('.') === b.split('.').slice(0, 3).join('.');
  if (net.isIPv6(a) && net.isIPv6(b)) return a.split(':').slice(0, 4).join(':') === b.split(':').slice(0, 4).join(':');
  return false;
}

export function deriveProxyFindings({env, system: sys, paths, dns: dnsResult}) {
  const findings = [];
  const envProxy = hasProxyConfig(env);
  const systemProxyOn = Boolean(sys?.http || sys?.https || sys?.socks);

  if (paths?.different) {
    if (sameEgressPool(paths.envProxyEgress, paths.directEgress)) {
      findings.push({
        severity: 'info',
        title: '出口 IP 末段变化，但属于同一地址池',
        detail: '两条路径分别为 ' + paths.envProxyEgress + ' 与 ' + paths.directEgress + '，位于同一网段，常见于运营商 NAT 池或负载均衡轮换；通常不代表代理分流。'
      });
    } else {
      findings.push({
        severity: envProxy || systemProxyOn ? 'risk' : 'warn',
        title: envProxy || systemProxyOn ? '代理与直连出口不在同一地址池' : '两次请求出口地址不同',
        detail: '继承环境的请求出口为 ' + paths.envProxyEgress + '，显式直连出口为 ' + paths.directEgress + '。浏览器、curl 与 Node.js 可能因此得到不同结果，建议核对代理 / VPN 分流规则。'
      });
    }
  } else if (paths?.envProxyEgress && paths?.directEgress && paths.envProxyEgress === paths.directEgress) {
    findings.push({severity: 'ok', title: '代理与直连出口一致', detail: '两条路径均为 ' + paths.directEgress + '，未发现分流导致的出口差异。'});
  }

  if (envProxy && !systemProxyOn && sys?.available !== false) {
    findings.push({severity: 'warn', title: '仅终端环境配置了代理', detail: 'HTTP(S)_PROXY 已设置，但系统代理未开启。依赖系统设置的图形应用与命令行工具可能走不同链路。'});
  }
  if (!envProxy && systemProxyOn) {
    findings.push({severity: 'warn', title: '仅系统代理已开启', detail: '系统代理为 ' + [sys.http, sys.https, sys.socks].filter(Boolean).join(' / ') + '，但终端环境变量未设置；curl 等命令默认可能直连。'});
  }
  if (sys?.pac) {
    findings.push({severity: 'info', title: '检测到 PAC 自动配置', detail: sys.pac + '；PAC 规则会按域名分流，需结合规则判断具体目标路径。'});
  }
  if (dnsResult && !dnsResult.consistent) {
    const ok = dnsResult.resolvers.filter(r => r.ok);
    const failed = dnsResult.resolvers.filter(r => !r.ok);
    findings.push({severity: 'info', title: '不同 DNS 解析器返回的地址不同', detail: ok.map(r => r.resolver + '：' + (r.addresses.join(', ') || '无 A 记录')).join('；') + '。CDN 通常会按解析器位置就近调度，因此结果不同不一定是故障；若所有解析器都应返回同一内网域名却不一致，则可能是 Split-Horizon DNS 或解析劫持。' + (failed.length ? ' 另有 ' + failed.map(r => r.resolver).join('、') + ' 查询失败（可能被网络拦截）。' : '')});
  }
  if (!findings.length) {
    findings.push({severity: 'ok', title: '未发现明显代理或 DNS 一致性问题', detail: '仍需结合目标域名的 PAC/NO_PROXY 规则与具体报错判断。'});
  }
  const level = findings.some(f => f.severity === 'risk') ? 'risk' : findings.some(f => f.severity === 'warn') ? 'warn' : 'ok';
  return {level, findings};
}

export async function runProxyDoctor(input = {}) {
  const target = input.target ? normalizeHost(input.target) : null;
  const [env, sys, paths] = await Promise.all([
    Promise.resolve(envProxy()),
    systemProxy(),
    pathComparison().catch(e => ({error: e.message}))
  ]);
  const dnsResult = target ? await dnsCompare(target.hostname).catch(e => ({hostname: target.hostname, consistent: false, error: e.message, resolvers: []})) : null;
  const verdict = deriveProxyFindings({env, system: sys, paths, dns: dnsResult});
  return {generatedAt: new Date().toISOString(), target, env, system: sys, paths, dns: dnsResult, ...verdict};
}
