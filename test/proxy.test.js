import test from 'node:test';
import assert from 'node:assert/strict';
import {parseScutil, envProxy, maskProxyValue, deriveProxyFindings, normalizeHost} from '../proxy.js';

test('解析 macOS scutil --proxy 输出', () => {
  const text = `
HTTPEnable : 1
HTTPProxy : proxy.company.com
HTTPPort : 8080
HTTPSEnable : 1
HTTPSProxy : secure.company.com
HTTPSPort : 8443
SOCKSEnable : 0
ProxyAutoConfigEnable : 1
ProxyAutoConfigURLString : http://wpad.company.com/proxy.pac
`;
  const s = parseScutil(text);
  assert.equal(s.HTTPProxy, 'proxy.company.com');
  assert.equal(s.HTTPPort, '8080');
  assert.equal(s.HTTPSPort, '8443');
  assert.equal(s.ProxyAutoConfigURLString, 'http://wpad.company.com/proxy.pac');
});

test('代理 URL 中的凭据会被脱敏', () => {
  assert.equal(maskProxyValue('http://user:secret@proxy:8080'), 'http://[已脱敏凭据]@proxy:8080');
  assert.equal(maskProxyValue('http://proxy:8080'), 'http://proxy:8080');
});

test('envProxy 只收集代理相关变量', () => {
  const env = {HTTPS_PROXY: 'http://p:1', PATH: '/usr/bin', NO_PROXY: 'localhost'};
  const out = envProxy(env);
  assert.equal(out.HTTPS_PROXY, 'http://p:1');
  assert.equal(out.NO_PROXY, 'localhost');
  assert.equal('PATH' in out, false);
});

test('normalizeHost 接受域名与完整 URL', () => {
  assert.equal(normalizeHost('example.com').hostname, 'example.com');
  assert.equal(normalizeHost('https://example.com/path').url, 'https://example.com/path');
  assert.throws(() => normalizeHost('ftp://example.com'));
  assert.throws(() => normalizeHost(''));
});

test('出口不一致时产生 risk 结论', () => {
  const v = deriveProxyFindings({
    env: {HTTPS_PROXY: 'http://p:1'},
    system: {http: 'p:1', https: 'p:1'},
    paths: {envProxyEgress: '10.0.0.1', directEgress: '203.0.113.9', different: true},
    dns: {consistent: true, resolvers: []}
  });
  assert.equal(v.level, 'risk');
  assert.ok(v.findings.some(f => f.title.includes('出口')));
});

test('DNS 跨解析器差异给出信息级说明而非误报风险', () => {
  const v = deriveProxyFindings({env: {}, system: {}, paths: {}, dns: {consistent: false, resolvers: [{resolver: 'A', ok: true, addresses: ['1.1.1.1']}]}});
  assert.equal(v.level, 'ok');
  assert.ok(v.findings.some(f => f.severity === 'info' && f.title.includes('DNS')));
});

test('同一 /24 NAT 池末段变化只给 info', () => {
  const v = deriveProxyFindings({env: {}, system: {}, paths: {envProxyEgress: '203.0.113.10', directEgress: '203.0.113.60', different: true}, dns: null});
  assert.ok(v.findings.some(f => f.severity === 'info'));
  assert.equal(v.level, 'ok');
});
