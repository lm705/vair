import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { directDNS, dohAddress, isIPAddress, refusedIPv6, remoteDNS } from '../src/dns.ts'

// The same table the program's own reading is held to (enginecfg
// TestDNSFieldsAgreeWithTheInterface).
const table: Record<string, string[]> = JSON.parse(
  readFileSync(new URL('../../internal/enginecfg/testdata/dnsfields.json', import.meta.url), 'utf8'),
)

test('the DNS fields accept what the program can use', () => {
  for (const [v, want] of Object.entries(table)) {
    const got: string[] = []
    if (dohAddress(v)) got.push('doh')
    if (directDNS(v)) got.push('direct')
    if (remoteDNS(v)) got.push('remote')
    assert.deepEqual(got, want, v)
  }
})

test('an IP address and nothing else', () => {
  for (const ok of ['0.0.0.0', '255.255.255.255', '192.0.2.10', '::1', '2001:db8::1', '::ffff:192.0.2.1']) assert.ok(isIPAddress(ok), ok)
  for (const no of ['', '256.0.0.1', '1.2.3', '01.2.3.4', '1:2:3', ':::', '192.0.2.1:53', '[::1]', 'example.com']) assert.ok(!isIPAddress(no), no)
})

// And the same table as enginecfg TestBlockedIPv6DNSServers.
const overIPv6: Record<string, boolean> = JSON.parse(
  readFileSync(new URL('../../internal/enginecfg/testdata/dnsipv6.json', import.meta.url), 'utf8'),
)

test('a server at an IPv6 address is refused while IPv6 is blocked', () => {
  for (const [v, want] of Object.entries(overIPv6)) {
    assert.equal(refusedIPv6(v), want, v)
    assert.equal(refusedIPv6(v, 'blocked'), want, v)
    assert.equal(refusedIPv6(v, 'tunnel'), false, v)
  }
})
