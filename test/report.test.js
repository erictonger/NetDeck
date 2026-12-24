import test from 'node:test';
import assert from 'node:assert/strict';
import {parsePing, parseCurlCode, deriveFindings, redactForPublic, redactText, renderReportHtml, escapeHtml} from '../report.js';

test('解析 macOS / Linux ping 统计', () => {
  const mac = '4 packets transmitted, 4 packets received, 25.0% packet loss\nround-trip min/avg/max/stddev = 30/42.5/55/10';
  const linux = '4 packets transmitted, 4 received, 0% packet loss\nrtt min/avg/max/mdev = 1.2/2.4/3.6/0.8 ms';
  assert.deepEqual(parsePing(mac), {lossPercent: 25, avgMs: 42.5});
  assert.deepEqual(parsePing(linux), {lossPercent: 0, avgMs: 2.4});
});

test('解析 curl HTTP 状态码', () => {
  assert.equal(parseCurlCode('HTTP/1.1 200 OK\nHTTP 200'), 200);
  assert.equal(parseCurlCode('HTTP/2 403'), 403);
  assert.equal(parseCurlCode('no status'), null);
});

test('高丢包与证书临期会进入结论', () => {
  const data = {
    egress: {ipv4: {ip: '203.0.113.1'}, ipv6: {ip: null}},
    dns: {consistent: true},
    checks: {
      ping: {ok: true, out: '4 packets received, 20.0% packet loss\nround-trip = 10/30/50'},
      curl: {ok: true, out: 'HTTP/1.1 200 OK\n总计 0.2s'},
      cert: {ok: true, authorized: true, daysLeft: 5, validTo: 'x'}
    }
  };
  const c = deriveFindings(data);
  assert.equal(c.level, 'risk');
  assert.ok(c.findings.some(f => f.title.includes('丢包')));
  assert.ok(c.findings.some(f => f.title.includes('证书即将到期')));
});

test('4xx 与 DNS 不一致给出 warn', () => {
  const data = {
    egress: {ipv4: {ip: '1.1.1.1'}, ipv6: {ip: null}},
    dns: {consistent: false},
    checks: {ping: {ok: true, out: '0% packet loss\nround-trip = 1/2/3'}, curl: {ok: true, out: 'HTTP/2 403'}, cert: {ok: true, authorized: true, daysLeft: 90}}
  };
  const c = deriveFindings(data);
  assert.equal(c.level, 'warn');
  assert.ok(c.findings.some(f => f.title.includes('403')));
});

test('内网地址与代理凭据脱敏', () => {
  assert.match(redactText('server 192.168.1.2 and 10.0.0.1'), /\[内网地址已脱敏\].*\[内网地址已脱敏\]/);
  assert.equal(redactText('http://u:p@proxy:8080'), 'http://[已脱敏凭据]@proxy:8080');
  assert.doesNotMatch(redactText('8.8.8.8'), /脱敏/);
});

test('外发报告隐藏主机名、网卡与代理明细', () => {
  const internal = {
    mode: 'internal',
    request: {hostname: 'example.com'},
    device: {system: 'macOS', hostname: 'eric-mac', interfaces: [{address: '10.0.0.5'}]},
    proxyEnv: {HTTPS_PROXY: 'http://u:p@proxy:8080'},
    egress: {ipv4: {ip: '203.0.113.1'}},
    conclusion: {level: 'ok', summary: 'ok', findings: []}
  };
  const pub = redactForPublic(internal);
  assert.equal(pub.mode, 'public');
  assert.equal(pub.device.hostname, '[已隐藏]');
  assert.deepEqual(pub.device.interfaces, []);
  assert.deepEqual(pub.proxyEnv, {configured: true});
  assert.equal(JSON.stringify(pub).includes('eric-mac'), false);
  assert.equal(JSON.stringify(pub).includes('10.0.0.5'), false);
});

test('HTML 转义防止目标与问题描述注入', () => {
  assert.equal(escapeHtml('<script>'), '&lt;script&gt;');
  const html = renderReportHtml({
    mode: 'public', version: '1.1.0', generatedAt: '2026-12-24T00:00:00Z',
    request: {hostname: 'x<script>', issue: '<img src=x>'},
    device: {system: 'macOS'}, egress: {}, dns: {resolvers: [], consistent: true},
    checks: {}, conclusion: {level: 'ok', summary: 's', findings: []}
  });
  assert.equal(html.includes('<script>'), false);
  assert.ok(html.includes('x&lt;script&gt;'));
});
