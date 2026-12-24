import net from 'node:net';
import {curl} from './network.js';

// 多源交叉验证：单一查询源可能受缓存、分流或服务商故障影响。
const SOURCES = {
  4: [
    {name: 'ipify', url: 'https://api4.ipify.org'},
    {name: 'AWS CheckIP', url: 'https://checkip.amazonaws.com/'},
    {name: 'icanhazip', url: 'https://ipv4.icanhazip.com'}
  ],
  6: [
    {name: 'ipify', url: 'https://api6.ipify.org'},
    {name: 'icanhazip', url: 'https://ipv6.icanhazip.com'}
  ]
};

export function ipToBigInt(ip) {
  if (net.isIPv4(ip)) {
    return BigInt(ip.split('.').reduce((acc, part) => ((acc << 8n) | BigInt(Number(part))), 0n));
  }
  if (!net.isIPv6(ip)) throw new Error('不是合法 IP 地址');
  const [left = '', right = ''] = ip.split('::');
  const head = left ? left.split(':') : [];
  const tail = right ? right.split(':') : [];
  const groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  if (groups.length !== 8) throw new Error('IPv6 地址格式不正确');
  return groups.reduce((acc, group) => (acc << 16n) | BigInt(parseInt(group || '0', 16)), 0n);
}

export function ipInCidr(ip, cidr) {
  const [range, prefixRaw] = String(cidr).split('/');
  if (!net.isIP(range)) throw new Error('CIDR 网段不合法：' + cidr);
  const prefix = Number(prefixRaw);
  const bits = net.isIPv4(range) ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) throw new Error('CIDR 前缀不合法：' + cidr);
  const mask = prefix === 0 ? 0n : ((1n << BigInt(bits)) - 1n) ^ ((1n << BigInt(bits - prefix)) - 1n);
  return (ipToBigInt(ip) & mask) === (ipToBigInt(range) & mask);
}

export async function egressFamily(family) {
  const results = await Promise.all(SOURCES[family].map(async source => {
    const r = await curl(['-f', source.url], 6500);
    const ip = (r.out || '').split('\n')[0].trim();
    const valid = net.isIP(ip) === family ? ip : null;
    return {
      name: source.name,
      url: source.url,
      ip: valid,
      ok: Boolean(valid),
      error: valid ? null : (r.error || '返回内容不是合法 IPv' + family)
    };
  }));
  const valid = results.filter(x => x.ip);
  const votes = new Map();
  for (const item of valid) votes.set(item.ip, (votes.get(item.ip) || 0) + 1);
  const consensus = [...votes.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] || null;
  let geo = null;
  if (consensus) {
    const g = await curl(['-f', 'https://ipinfo.io/' + consensus + '/json'], 6500);
    try { geo = JSON.parse(g.out); } catch { geo = null; }
  }
  return {
    family,
    ip: consensus,
    agreement: valid.length && consensus ? Math.round((votes.get(consensus) / valid.length) * 100) : 0,
    sources: results,
    geo: geo ? {
      ip: geo.ip,
      hostname: geo.hostname || '',
      city: geo.city || '',
      region: geo.region || '',
      country: geo.country || '',
      location: [geo.country, geo.region, geo.city].filter(Boolean).join(' · '),
      isp: geo.org || '',
      asn: asnFromOrg(geo.org),
      timezone: geo.timezone || ''
    } : null
  };
}

export function asnFromOrg(org) {
  const match = String(org || '').match(/AS\d+/i);
  return match ? match[0].toUpperCase() : null;
}

export async function detectEgress() {
  const [ipv4, ipv6] = await Promise.all([egressFamily(4), egressFamily(6)]);
  return {generatedAt: new Date().toISOString(), ipv4, ipv6};
}

export function parseWhitelist(text) {
  return String(text || '')
    .split(/[\s,;，；]+/)
    .map(x => x.trim())
    .filter(Boolean)
    .map(raw => {
      const upper = raw.toUpperCase();
      if (/^AS\d+$/.test(upper)) return {raw, type: 'asn', value: upper};
      if (raw.includes('/')) return {raw, type: 'cidr', value: raw};
      if (net.isIP(raw)) return {raw, type: 'ip', value: raw};
      return {raw, type: 'invalid', value: raw};
    });
}

export function checkWhitelist(egress, text) {
  const entries = parseWhitelist(text);
  const candidates = [egress?.ipv4?.ip, egress?.ipv6?.ip].filter(Boolean);
  const asn = egress?.ipv4?.geo?.asn || egress?.ipv6?.geo?.asn || null;
  const rows = entries.map(entry => {
    if (entry.type === 'invalid') {
      return {...entry, match: false, status: '无法识别', detail: '仅支持单个 IP、CIDR 网段（如 203.0.113.0/24）或 ASN（如 AS15169）'};
    }
    if (entry.type === 'asn') {
      const match = asn === entry.value;
      return {...entry, match, status: match ? '命中' : '未命中', detail: asn ? '当前出口 ASN 为 ' + asn : '未获取到当前出口 ASN'};
    }
    let matchedIp = null;
    let error = null;
    for (const ip of candidates) {
      try {
        const hit = entry.type === 'ip' ? ip === entry.value : ipInCidr(ip, entry.value);
        if (hit) { matchedIp = ip; break; }
      } catch (e) { error = e.message; }
    }
    return {
      ...entry,
      match: Boolean(matchedIp),
      status: matchedIp ? '命中' : '未命中',
      detail: error ? error : matchedIp ? '当前出口 ' + matchedIp + ' 命中该规则' : '当前公网出口不在该规则范围内'
    };
  });
  return {
    rows,
    matched: rows.some(r => r.match),
    asn,
    currentIps: candidates,
    suggestedRules: candidates.map(ip => net.isIPv4(ip) ? ip + '/32' : ip + '/128')
  };
}
