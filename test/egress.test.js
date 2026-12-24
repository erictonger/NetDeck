import test from 'node:test';
import assert from 'node:assert/strict';
import {ipInCidr, parseWhitelist, checkWhitelist, asnFromOrg, ipToBigInt} from '../egress.js';

test('IPv4 CIDR 包含判断正确', () => {
  assert.equal(ipInCidr('203.0.113.10', '203.0.113.0/24'), true);
  assert.equal(ipInCidr('203.0.114.10', '203.0.113.0/24'), false);
  assert.equal(ipInCidr('10.1.2.3', '10.0.0.0/8'), true);
  assert.equal(ipInCidr('192.168.1.1', '192.168.1.0/24'), true);
});

test('IPv6 CIDR 包含判断正确', () => {
  assert.equal(ipInCidr('2001:db8::1', '2001:db8::/32'), true);
  assert.equal(ipInCidr('2001:db9::1', '2001:db8::/32'), false);
  assert.equal(ipInCidr('::1', '::1/128'), true);
});

test('非法 CIDR 抛错而不是误判', () => {
  assert.throws(() => ipInCidr('1.2.3.4', '1.2.3.0/33'));
  assert.throws(() => ipInCidr('not-ip', '1.2.3.0/24'));
  assert.throws(() => ipToBigInt('999.1.1.1'));
});

test('白名单文本解析区分 IP / CIDR / ASN / 无效项', () => {
  const entries = parseWhitelist('1.1.1.1, 10.0.0.0/8\nAS15169；not-a-rule');
  assert.deepEqual(entries.map(e => e.type), ['ip', 'cidr', 'asn', 'invalid']);
  assert.equal(entries[2].value, 'AS15169');
});

test('ASN 从 IPinfo org 文本提取', () => {
  assert.equal(asnFromOrg('AS15169 Google LLC'), 'AS15169');
  assert.equal(asnFromOrg('Google LLC'), null);
});

test('checkWhitelist 能判定命中、未命中与建议规则', () => {
  const egress = {ipv4: {ip: '203.0.113.10', geo: {asn: 'AS64500'}}, ipv6: {ip: null, geo: null}};
  const hit = checkWhitelist(egress, '203.0.113.0/24');
  assert.equal(hit.matched, true);
  assert.equal(hit.rows[0].match, true);
  assert.deepEqual(hit.suggestedRules, ['203.0.113.10/32']);

  const miss = checkWhitelist(egress, '198.51.100.0/24\nAS99999');
  assert.equal(miss.matched, false);
  assert.equal(miss.rows.every(r => !r.match), true);

  const asnHit = checkWhitelist(egress, 'as64500');
  assert.equal(asnHit.matched, true);
});
