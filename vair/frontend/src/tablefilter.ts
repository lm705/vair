// The table's filter box and the TYPE pills beside it.
import { ex } from './hints'
import type { Desc } from './hints'

// TYPE pills: [label, protocol value] — exact 1.10 set/order.
export const PROTOS: [string, string][] = [
  ['vless', 'vless'],
  ['vmess', 'vmess'],
  ['trojan', 'trojan'],
  ['ss', 'ss'],
  ['ss2022', 'ss2022'],
  ['hy2', 'hysteria2'],
  ['hy1', 'hysteria'],
  ['tuic', 'tuic'],
  ['anytls', 'anytls'],
  ['wg', 'wireguard'],
  ['socks', 'socks'],
  ['http', 'http'],
  ['json', 'json'],
]

export const FILTER_TITLE =
  'Filter by name, host, type, transport or security. + combines conditions: germany+ws+tls needs all three (name, transport, security); germany+poland matches either (same column). Use field: to target a column, e.g. name:russia. unlock:chatgpt keeps the servers the last service check found it open on.'

// The same thing said properly, for the mark beside the box. The tooltip above
// is one line by necessity; a filter with three ways to combine words earns
// worked examples, and those are the part people copy. The examples themselves
// are left in English — they are what you type.
export const FILTER_HELP: Desc = {
  en: 'Hides every row that does not match what you type. One word is searched for everywhere at once: the name, the address, the type, the transport and the security. To search one column only, put its name and a colon in front — name:, host:, type:, transport:, security:. Conditions are joined with a plus. Conditions about different columns must all match; two conditions about the same column mean either of them. Case does not matter and part of a word is enough — except the codes of a type, a transport or a security (vless, ss, hy2, ws, tls, reality…), which are compared whole, so ss does not find vless. The figure beside the box counts the rows left against the tab total.',
  mono: true,
  opts: [
    ex('germany', 'Anywhere: the name, the address or the type.'),
    ex('name:germany', 'The name only — an address that happens to contain it is left out.'),
    ex('germany+ws+tls', 'All three at once: the name, the ws transport and TLS security.'),
    ex('name:germany+host:185.', 'Two columns at once: the name contains germany AND the address contains 185. Spaces around the plus are allowed.'),
    ex('germany+poland', 'Either of them — two words for the same column widen the search instead of narrowing it.'),
    ex('host:185.', 'Every server whose address contains it — 185.1.2.3 and 10.185.0.1 alike.'),
    ex('type:vless', 'One protocol. Bare vless, ss, hy2, wg, ws, reality and the like are recognised without the prefix.'),
    ex('unlock:chatgpt', 'The servers the last service check found ChatGPT open on. Servers nobody checked are left out — the honest answer for them is unknown.'),
  ],
}
