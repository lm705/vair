// The window's colours over its base theme (core/theme.go keeps the choice).
//
// Every colour is a CSS variable; dark and light are two sets of values. Over
// each the user picks three things, each on its own: a background — the
// window, panels, lines and text; a colour theme — colours for the roles; and,
// if they like, a colour of their own for any role. A colour theme never
// touches the background. A role is one colour for everything that means it:
// PROXY's colour is its mode button, the connection bar while a PROXY session
// is up and the connected row of the table, and the tints of the last two are
// worked out of it here, the way the base's own tints are made. The values are
// set as inline styles on <html> and <body>: inline beats both the dark values
// on :root and the light ones on body.theme-light.

export type Base = 'dark' | 'light'
export type Appearance = { surface?: string; bg?: string; preset?: string; colors?: Record<string, string> }

// ── backgrounds ─────────────────────────────────────────────────────────────
// What each sets; nothing for the base's own, which is the stylesheet.
export type Surface = { id: string; en: string; vars: Record<string, string>; swatch: [string, string, string] }

const surface = (id: string, en: string, v: string[]): Surface => {
  const keys = ['bg', 'bg2', 'bg3', 'bg4', 'border', 'border2', 'text', 'dim', 'dim2']
  const vars: Record<string, string> = {}
  keys.forEach((k, i) => (vars[k] = v[i]))
  return { id, en, vars, swatch: [v[0], v[2], v[6]] }
}

export const SURFACES: Record<Base, Surface[]> = {
  dark: [
    { id: 'vair', en: 'Vair', vars: {}, swatch: ['#0c0c0c', '#181818', '#c8c8c8'] },
    surface('oled', 'OLED black', ['#000000', '#060606', '#0d0d0d', '#141414', '#1a1a1a', '#222222', '#c8c8c8', '#808080', '#262626']),
    surface('graphite', 'Graphite', ['#1b1d21', '#212429', '#282b31', '#30343b', '#363a41', '#41464e', '#d6d9de', '#9aa1aa', '#3c4149']),
    surface('night', 'Night blue', ['#0d1424', '#111a2e', '#162138', '#1c2943', '#213050', '#2a3b5e', '#cfd8e6', '#8b98b2', '#2a3756']),
    surface('deepsea', 'Deep sea', ['#0a1418', '#0e1b21', '#13232b', '#192d36', '#1e3540', '#27434f', '#d3e6ec', '#8eaab5', '#24404b']),
    surface('pine', 'Pine', ['#0c140f', '#101b14', '#15231a', '#1b2c21', '#203428', '#294232', '#d5e7da', '#8fab98', '#26402f']),
    surface('plum', 'Plum', ['#1a1016', '#21141c', '#2a1924', '#331f2c', '#3b2433', '#4a2d40', '#ecd9e3', '#b08da0', '#43293a']),
  ],
  light: [
    { id: 'vair', en: 'Vair', vars: {}, swatch: ['#f4f4f5', '#ececef', '#18181b'] },
    surface('warm', 'Warm paper', ['#f5f1e8', '#fffdf8', '#efe9dc', '#e6dfcf', '#ddd4c2', '#cfc5b0', '#2a2520', '#6b6257', '#d6ccb8']),
    surface('cool', 'Cool grey', ['#eef2f7', '#ffffff', '#e6ecf3', '#dbe3ed', '#d1dae5', '#c2cddb', '#1b2430', '#5b6776', '#c7d1de']),
    surface('paleblue', 'Pale blue', ['#eef5fb', '#fbfdff', '#e3eef8', '#d6e6f4', '#cfe0ef', '#b9d0e6', '#13243a', '#51677f', '#c3d6ea']),
    surface('palegreen', 'Pale green', ['#eff7f1', '#fbfefc', '#e2f0e6', '#d4e8da', '#cde3d3', '#b5d4be', '#14281b', '#4f6b58', '#c2dccb']),
    surface('palepink', 'Pale pink', ['#fbf1f5', '#fffafc', '#f6e6ee', '#efd9e4', '#ead0dd', '#dfbccd', '#2d1a24', '#7a5767', '#e3c6d4']),
  ],
}

// ── colour themes ───────────────────────────────────────────────────────────
// Colour themes give the accent and the modes a palette and leave every other
// role — the table's marks among them — its own colour. Mono themes give every
// role one hue, but errors and warnings, which keep a hue of their own so they
// still stand out. Neither touches the background. A role the user gave a
// colour wins over the theme's.
export type Preset = { id: string; en: string; kind: 'colour' | 'mono'; roles?: Record<string, string>; swatch: [string, string, string] }

const colourTheme = (id: string, en: string, accent: string, proxy: string, tun: string, dpi: string): Preset => ({
  id,
  en,
  kind: 'colour',
  roles: { accent, proxy, tun, dpi },
  swatch: [accent, proxy, tun],
})

const monoTheme = (id: string, en: string, hex: string, bright: string, soft: string, error: string, warn: string): Preset => ({
  id,
  en,
  kind: 'mono',
  roles: {
    accent: hex, proxy: hex, tun: hex, dpi: hex, success: bright, protocol: hex,
    transport: soft, security: soft, ping_fast: bright, ping_slow: soft, speed: bright, traffic: bright, error, warn,
  },
  swatch: [hex, bright, soft],
})

export const PRESETS: Record<Base, Preset[]> = {
  dark: [
    { id: 'vair', en: 'Vair', kind: 'colour', swatch: ['#e8c547', '#4ade80', '#60a5fa'] },
    colourTheme('rose', 'Rose', '#f472b6', '#f9a8d4', '#c4b5fd', '#fda4af'),
    colourTheme('ocean', 'Ocean', '#38bdf8', '#22d3ee', '#60a5fa', '#2dd4bf'),
    colourTheme('forest', 'Forest', '#4ade80', '#86efac', '#2dd4bf', '#5eead4'),
    colourTheme('red', 'Red', '#ff6b6b', '#fca5a5', '#fb923c', '#fbbf24'),
    monoTheme('mono', 'Mono', '#d4d4d4', '#e5e5e5', '#a3a3a3', '#e08a8a', '#d9b98a'),
    monoTheme('mono-blue', 'Mono blue', '#93c5fd', '#bfdbfe', '#7aa2d6', '#e08a8a', '#d9b98a'),
    monoTheme('mono-green', 'Mono green', '#86efac', '#bbf7d0', '#6fbf8c', '#e08a8a', '#d9b98a'),
    monoTheme('mono-amber', 'Mono amber', '#fcd34d', '#fde68a', '#c9a656', '#e08a8a', '#e8a97a'),
    monoTheme('mono-pink', 'Mono pink', '#f9a8d4', '#fbcfe8', '#c98aae', '#f0a070', '#d9b98a'),
    monoTheme('mono-red', 'Mono red', '#fca5a5', '#fecaca', '#d98c8c', '#fdba74', '#d9b98a'),
  ],
  light: [
    { id: 'vair', en: 'Vair', kind: 'colour', swatch: ['#b8860b', '#15803d', '#2563eb'] },
    colourTheme('rose', 'Rose', '#c2185b', '#be185d', '#7c3aed', '#9d174d'),
    colourTheme('sky', 'Sky', '#0369a1', '#0e7490', '#2563eb', '#0f766e'),
    colourTheme('mint', 'Mint', '#15803d', '#047857', '#0e7490', '#0f766e'),
    colourTheme('red', 'Red', '#b91c1c', '#dc2626', '#c2410c', '#a16207'),
    monoTheme('ink', 'Ink', '#262626', '#171717', '#525252', '#b42318', '#8a5a00'),
    monoTheme('ink-blue', 'Blue ink', '#1e3a8a', '#1e40af', '#475f8f', '#b42318', '#8a5a00'),
    monoTheme('ink-green', 'Green ink', '#14532d', '#166534', '#4a6b55', '#b42318', '#8a5a00'),
    monoTheme('sepia', 'Sepia', '#78350f', '#7c2d12', '#7d6347', '#b42318', '#9a6700'),
    monoTheme('wine', 'Wine', '#831843', '#9d174d', '#7a5566', '#c2410c', '#8a5a00'),
    monoTheme('ink-red', 'Red ink', '#991b1b', '#7f1d1d', '#8f5a5a', '#c2410c', '#8a5a00'),
  ],
}

// customSurface works a background out of one colour: the window is that
// colour, held dark on the dark base and light on the light one, and the
// panels, lines and text are steps of its hue.
export function customSurface(base: Base, hex: string): Surface {
  const [h, s0, l0] = hslOf(hex)
  const s = Math.min(s0, 0.5)
  const at = (l: number, sat = s) => hexOfHsl(h, sat, Math.min(1, Math.max(0, l)))
  let v: string[]
  if (base === 'dark') {
    const l = Math.min(l0, 0.2)
    v = [at(l), at(l + 0.025), at(l + 0.05), at(l + 0.08), at(l + 0.1), at(l + 0.14), at(0.86, Math.min(s0, 0.25)), at(0.6, Math.min(s0, 0.15)), at(l + 0.13)]
  } else {
    const l = Math.max(l0, 0.9)
    v = [at(l), at(l + 0.04), at(l - 0.03), at(l - 0.065), at(l - 0.095), at(l - 0.15), at(0.12, Math.min(s0, 0.3)), at(0.38, Math.min(s0, 0.15)), at(l - 0.13)]
  }
  return surface('own', 'Your own colour', v)
}

// surfaceOf is the background chosen over a base: the user's own colour, or a
// ready one. A choice made before the background was a setting of its own
// named it as the ready theme.
export function surfaceOf(base: Base, a?: Appearance | null): Surface | undefined {
  if (a?.bg && validHex(a.bg)) return customSurface(base, a.bg)
  const id = a?.surface || a?.preset || ''
  return SURFACES[base].find((x) => x.id === id && x.id !== 'vair')
}

// normalizeAppearance moves a background chosen as a ready theme, before the
// background was a setting of its own, to where it belongs now.
export function normalizeAppearance(base: Base, a?: Appearance | null): Appearance {
  const out: Appearance = { ...(a || {}) }
  if (out.preset && !PRESETS[base].some((x) => x.id === out.preset)) {
    if (!out.surface && SURFACES[base].some((x) => x.id === out.preset)) out.surface = out.preset
    delete out.preset
  }
  return out
}

// presetOf is the colour theme chosen over a base.
export function presetOf(base: Base, a?: Appearance | null): Preset | undefined {
  return PRESETS[base].find((x) => x.id === a?.preset)
}

// The base's own window and panel colours, for the contrast of a colour
// against what it sits on when the background is the base's own.
const BASE_BG: Record<Base, string> = { dark: '#111111', light: '#ffffff' }

// ── roles ───────────────────────────────────────────────────────────────────
// group is the heading the editor puts it under.
export type Role = { id: string; en: string; desc: string; group: string }

export const ROLE_GROUPS = ['Window', 'Modes', 'States', 'Table and statistics']

export const ROLES: Role[] = [
  { id: 'accent', group: 'Window', en: 'Accent', desc: 'Active buttons and switches, marks, the best ping at the top, the connection bar while connecting.' },
  { id: 'proxy', group: 'Modes', en: 'PROXY', desc: 'The PROXY button, the connection bar and the connected row in PROXY mode.' },
  { id: 'tun', group: 'Modes', en: 'TUN', desc: 'The TUN button, the connection bar and the connected row in TUN mode.' },
  { id: 'dpi', group: 'Modes', en: 'DPI bypass', desc: 'The connection bar and marks while the DPI bypass runs without a VPN.' },
  { id: 'success', group: 'States', en: 'Success', desc: 'A check that worked.' },
  { id: 'error', group: 'States', en: 'Errors', desc: 'Failures, and the connection bar after an error.' },
  { id: 'warn', group: 'States', en: 'Warnings', desc: 'Warnings and notes that need a look.' },
  { id: 'protocol', group: 'Table and statistics', en: 'Protocol', desc: 'The VLESS, VMess, Trojan, Shadowsocks and other protocol marks.' },
  { id: 'transport', group: 'Table and statistics', en: 'Transport', desc: 'The tcp, ws, grpc, h2, xhttp and other transport marks.' },
  { id: 'security', group: 'Table and statistics', en: 'Security', desc: 'The tls and reality marks.' },
  { id: 'ping_fast', group: 'Table and statistics', en: 'Fast ping', desc: 'A ping under 150 ms. By default the colour of success.' },
  { id: 'ping_slow', group: 'Table and statistics', en: 'Slow ping', desc: 'A ping of 150 ms and more. By default the accent.' },
  { id: 'speed', group: 'Table and statistics', en: 'Speed', desc: 'A measured speed, a speed test under way and the best speed at the top.' },
  { id: 'traffic', group: 'Table and statistics', en: 'Traffic', desc: 'The traffic of the session and in total, at the top.' },
]

// MULTI is a role's value for "each mark its own colour": the base's way for
// protocols, transports and security, and the way back to it over a theme that sets one.
export const MULTI = 'multi'
export const MULTI_ROLES = new Set(['protocol', 'transport', 'security'])
// The colours a multi-coloured role shows, for its contrast.
const MULTI_COLOURS: Record<Base, Record<string, string[]>> = {
  dark: {
    protocol: ['#e8c547', '#818cf8', '#f87171', '#2dd4bf', '#4ade80', '#fb923c', '#c084fc'],
    transport: ['#818cf8', '#fb923c', '#60a5fa', '#4ade80', '#c084fc'],
    security: ['#60a5fa', '#c084fc'],
  },
  light: {
    protocol: ['#b8860b', '#4f46e5', '#dc2626', '#0d9488', '#15803d', '#ea580c', '#9333ea'],
    transport: ['#4f46e5', '#ea580c', '#2563eb', '#15803d', '#9333ea'],
    security: ['#2563eb', '#9333ea'],
  },
}
export const multiColours = (base: Base, role: string) => MULTI_COLOURS[base][role] || []

// A role that, with no colour of its own, shows another role's.
const FOLLOWS: Record<string, string> = { ping_fast: 'success', ping_slow: 'accent' }

// Each role's colour as the base has it.
export const ROLE_DEFAULT: Record<Base, Record<string, string>> = {
  dark: {
    accent: '#e8c547', proxy: '#4ade80', tun: '#60a5fa', dpi: '#2dd4bf', success: '#4ade80', error: '#f87171', warn: '#fb923c',
    protocol: MULTI, transport: MULTI, security: MULTI, ping_fast: '#4ade80', ping_slow: '#e8c547', speed: '#2dd4bf', traffic: '#2dd4bf',
  },
  light: {
    accent: '#b8860b', proxy: '#15803d', tun: '#2563eb', dpi: '#0d9488', success: '#15803d', error: '#dc2626', warn: '#ea580c',
    protocol: MULTI, transport: MULTI, security: MULTI, ping_fast: '#15803d', ping_slow: '#b8860b', speed: '#0d9488', traffic: '#0d9488',
  },
}

// Colours offered for each role: bright on dark, deep on light — all of them
// readable on the base's panels.
export const SWATCHES: Record<Base, Record<string, string[]>> = {
  dark: {
    accent: ['#e8c547', '#f59e0b', '#5eead4', '#60a5fa', '#f472b6', '#a3e635', '#c084fc', '#fb7185'],
    proxy: ['#4ade80', '#34d399', '#a3e635', '#22d3ee', '#facc15', '#f472b6'],
    tun: ['#60a5fa', '#38bdf8', '#818cf8', '#22d3ee', '#2dd4bf', '#a78bfa'],
    dpi: ['#2dd4bf', '#5eead4', '#22d3ee', '#34d399', '#a3e635', '#fbbf24'],
    success: ['#4ade80', '#34d399', '#22c55e', '#a3e635', '#2dd4bf'],
    error: ['#f87171', '#fb7185', '#f43f5e', '#ef4444', '#fb923c'],
    warn: ['#fb923c', '#fbbf24', '#f59e0b', '#fdba74', '#facc15'],
    protocol: ['#a1a1aa', '#e8c547', '#818cf8', '#60a5fa', '#2dd4bf', '#f472b6'],
    transport: ['#a1a1aa', '#818cf8', '#60a5fa', '#2dd4bf', '#c084fc', '#f472b6'],
    security: ['#a1a1aa', '#60a5fa', '#c084fc', '#2dd4bf', '#e8c547', '#f472b6'],
    ping_fast: ['#4ade80', '#34d399', '#a3e635', '#2dd4bf', '#60a5fa', '#e5e5e5'],
    ping_slow: ['#e8c547', '#fbbf24', '#fb923c', '#facc15', '#a1a1aa', '#c084fc'],
    speed: ['#2dd4bf', '#22d3ee', '#60a5fa', '#4ade80', '#c084fc', '#e5e5e5'],
    traffic: ['#2dd4bf', '#22d3ee', '#60a5fa', '#4ade80', '#e8c547', '#e5e5e5'],
  },
  light: {
    accent: ['#b8860b', '#c2410c', '#0d9488', '#2563eb', '#db2777', '#65a30d', '#9333ea', '#e11d48'],
    proxy: ['#15803d', '#059669', '#4d7c0f', '#0e7490', '#a16207', '#be185d'],
    tun: ['#2563eb', '#0284c7', '#4f46e5', '#0891b2', '#0d9488', '#7c3aed'],
    dpi: ['#0d9488', '#0f766e', '#0891b2', '#059669', '#65a30d', '#b45309'],
    success: ['#15803d', '#059669', '#16a34a', '#4d7c0f', '#0d9488'],
    error: ['#dc2626', '#e11d48', '#be123c', '#b91c1c', '#ea580c'],
    warn: ['#ea580c', '#d97706', '#b45309', '#c2410c', '#ca8a04'],
    protocol: ['#52525b', '#b8860b', '#4f46e5', '#2563eb', '#0d9488', '#db2777'],
    transport: ['#52525b', '#4f46e5', '#2563eb', '#0d9488', '#9333ea', '#db2777'],
    security: ['#52525b', '#2563eb', '#9333ea', '#0d9488', '#b8860b', '#db2777'],
    ping_fast: ['#15803d', '#059669', '#4d7c0f', '#0d9488', '#2563eb', '#262626'],
    ping_slow: ['#b8860b', '#b45309', '#c2410c', '#a16207', '#52525b', '#9333ea'],
    speed: ['#0d9488', '#0891b2', '#2563eb', '#15803d', '#9333ea', '#262626'],
    traffic: ['#0d9488', '#0891b2', '#2563eb', '#15803d', '#b8860b', '#262626'],
  },
}

// ownColour is a role's colour of the user's, '' with none.
export function ownColour(a: Appearance | null | undefined, role: string): string {
  const v = a?.colors?.[role] || ''
  return validHex(v) || (v === MULTI && MULTI_ROLES.has(role)) ? v : ''
}

// themeColour is a role's colour with nothing of the user's: the ready
// theme's, else that of the role it follows, else the base's.
export function themeColour(base: Base, a: Appearance | null | undefined, role: string): string {
  const p = presetOf(base, a)?.roles?.[role]
  if (p) return p
  const f = FOLLOWS[role]
  if (f) return roleColour(base, a, f)
  return ROLE_DEFAULT[base][role]
}

// roleColour is the colour a role shows: the user's, else the theme's.
export function roleColour(base: Base, a: Appearance | null | undefined, role: string): string {
  return ownColour(a, role) || themeColour(base, a, role)
}

// ── colour arithmetic ───────────────────────────────────────────────────────
const HEX = /^#[0-9a-fA-F]{6}$/
export const validHex = (v: string) => HEX.test((v || '').trim())

function rgbOf(hex: string): [number, number, number] {
  const n = parseInt(hex.slice(1), 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}

function hslOf(hex: string): [number, number, number] {
  const [r, g, b] = rgbOf(hex).map((v) => v / 255)
  const max = Math.max(r, g, b)
  const min = Math.min(r, g, b)
  const l = (max + min) / 2
  if (max === min) return [0, 0, l]
  const d = max - min
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min)
  let h = max === r ? (g - b) / d + (g < b ? 6 : 0) : max === g ? (b - r) / d + 2 : (r - g) / d + 4
  h /= 6
  return [h, s, l]
}

function hexOfHsl(h: number, s: number, l: number): string {
  const hue = (p: number, q: number, t: number) => {
    if (t < 0) t += 1
    if (t > 1) t -= 1
    if (t < 1 / 6) return p + (q - p) * 6 * t
    if (t < 1 / 2) return q
    if (t < 2 / 3) return p + (q - p) * (2 / 3 - t) * 6
    return p
  }
  let r: number, g: number, b: number
  if (s === 0) r = g = b = l
  else {
    const q = l < 0.5 ? l * (1 + s) : l + s - l * s
    const p = 2 * l - q
    r = hue(p, q, h + 1 / 3)
    g = hue(p, q, h)
    b = hue(p, q, h - 1 / 3)
  }
  return '#' + [r, g, b].map((v) => Math.round(v * 255).toString(16).padStart(2, '0')).join('')
}

// tint is a colour's hue at a given saturation ceiling and lightness — how the
// base's own bar and row tints relate to their mode's colour.
function tint(hex: string, sMax: number, l: number): string {
  const [h, s] = hslOf(hex)
  return hexOfHsl(h, Math.min(s, sMax), l)
}

// contrast is the WCAG ratio between two colours, 1 to 21.
export function contrast(a: string, b: string): number {
  const lum = (hex: string) => {
    const c = rgbOf(hex).map((v) => {
      const x = v / 255
      return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4)
    })
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
  }
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p)
  return (x + 0.05) / (y + 0.05)
}

// panelOf is what a role's colour mostly sits on: the theme's panels.
export function panelOf(base: Base, a?: Appearance): string {
  return surfaceOf(base, a)?.vars.bg2 || BASE_BG[base]
}

// ── the variables ───────────────────────────────────────────────────────────
// Every variable this file may set, for taking them all away.
const MANAGED = [
  'bg', 'bg2', 'bg3', 'bg4', 'border', 'border2', 'text', 'dim', 'dim2',
  'accent', 'green', 'red', 'orange',
  'm-proxy', 'm-tun', 'm-dpi',
  'cbar-cp', 'cbar-cp-bd', 'cbar-tun', 'cbar-tun-bd', 'cbar-dpi', 'cbar-dpi-bd',
  'cbar-cc', 'cbar-cc-bd', 'cbar-ce', 'cbar-ce-bd', 'row-cp', 'row-ct',
  'c-proto', 'c-tr', 'c-sec', 'c-ping-fast', 'c-ping-slow', 'c-speed', 'c-traffic',
]

// themeVars works out every variable from the choice. Empty for the base's own
// theme with no colours of the user's: the stylesheet is the base.
export function themeVars(base: Base, a?: Appearance | null): Record<string, string> {
  const colors = a?.colors || {}
  const preset = presetOf(base, a)
  const surf = surfaceOf(base, a)
  if (!Object.keys(colors).length && !surf && (!preset || preset.id === 'vair')) return {}
  const out: Record<string, string> = { ...(surf?.vars || {}) }
  const dark = base === 'dark'
  // A grey has no hue to tint with: its bar and row are a step off the
  // window's grey instead, or they would be the window itself.
  const grey = (hex: string) => hslOf(hex)[1] < 0.1
  const at = (hex: string, sMax: number, hue: number, gray: number) => tint(hex, sMax, grey(hex) ? gray : hue)
  // The bar's fill and line, and a connected row, from a role's colour.
  const fill = (hex: string) => (dark ? at(hex, 0.65, 0.07, 0.13) : at(hex, 0.6, 0.91, 0.89))
  const line = (hex: string) => (dark ? at(hex, 0.42, 0.17, 0.27) : at(hex, 0.42, 0.75, 0.68))
  const row = (hex: string) => (dark ? at(hex, 0.65, 0.07, 0.13) : at(hex, 0.55, 0.94, 0.91))
  // Only the roles the user or the theme gave a colour: the base's own tints
  // were chosen by hand and stay for the rest.
  const set = (role: string, vars: (hex: string) => Record<string, string>) => {
    const v = ownColour(a, role) || preset?.roles?.[role] || ''
    if (validHex(v)) Object.assign(out, vars(v))
  }
  set('accent', (c) => ({
    accent: c,
    'cbar-cc': dark ? at(c, 0.35, 0.06, 0.12) : at(c, 0.6, 0.91, 0.89),
    'cbar-cc-bd': dark ? at(c, 0.4, 0.13, 0.24) : at(c, 0.5, 0.72, 0.68),
  }))
  set('proxy', (c) => ({ 'm-proxy': c, 'cbar-cp': fill(c), 'cbar-cp-bd': line(c), 'row-cp': row(c) }))
  set('tun', (c) => ({ 'm-tun': c, 'cbar-tun': fill(c), 'cbar-tun-bd': line(c), 'row-ct': row(c) }))
  set('dpi', (c) => ({ 'm-dpi': c, 'cbar-dpi': fill(c), 'cbar-dpi-bd': line(c) }))
  set('success', (c) => ({ green: c }))
  set('error', (c) => ({ red: c, 'cbar-ce': fill(c), 'cbar-ce-bd': line(c) }))
  set('warn', (c) => ({ orange: c }))
  // The table's marks. With nothing set they keep the stylesheet's colours,
  // the pings following success and the accent.
  set('protocol', (c) => ({ 'c-proto': c }))
  set('transport', (c) => ({ 'c-tr': c }))
  set('security', (c) => ({ 'c-sec': c }))
  set('ping_fast', (c) => ({ 'c-ping-fast': c }))
  set('ping_slow', (c) => ({ 'c-ping-slow': c }))
  set('speed', (c) => ({ 'c-speed': c }))
  set('traffic', (c) => ({ 'c-traffic': c }))
  return out
}

// applyAppearance sets the variables for the base on screen and takes away any
// it no longer sets.
export function applyAppearance(base: Base, a?: Appearance | null) {
  const vars = themeVars(base, a)
  for (const el of [document.documentElement, document.body]) {
    for (const id of MANAGED) {
      const v = vars[id]
      if (v) el.style.setProperty('--' + id, v)
      else el.style.removeProperty('--' + id)
    }
  }
}

// setFontVar writes one of the two text-size variables. The tab buttons carry
// `transition:all`, so their text size arrives 150ms after the others — that is
// the transition doing its job, not a missed repaint.
export function setFontVar(name: string, px: number) {
  document.documentElement.style.setProperty(name, px + 'px')
}
