import type { ConfigService } from '../../bindings/vair/internal/services'

export type Row = NonNullable<Awaited<ReturnType<typeof ConfigService.Window>>>[number]

// Sort is "idx" (original order) or "<column>" / "<column>:desc" — the table
// header cycles a column through natural → reversed → off. The backend
// (core/memstore.go lessKey) knows the same names.
export type SortCol = 'type' | 'name' | 'host' | 'transport' | 'security' | 'ping' | 'stab' | 'speed' | 'exit'
export type Sort = 'idx' | SortCol | `${SortCol}:desc`

// View is what the table shows: a tab, sorted and filtered. One object per
// view, so it can be compared by identity.
export type View = { tab: string; sort: Sort; filter: string; protos: string[] }

export type Menu =
  | { kind: 'row'; x: number; y: number; idx: number }
  | { kind: 'empty'; x: number; y: number }
  | { kind: 'tab'; x: number; y: number; tab: any }

// A toast's button — the "Undo" after a delete.
export type ToastAction = { label: string; run: () => void }
export type ShowToast = (text: string, action?: ToastAction, ms?: number) => void

// TT translates an English text into the interface language.
export type TT = (en: string) => string

// The detached AUTO window loads the same app at /?view=auto; the CSS of
// body.auto-standalone then hides everything except the title bar and the panel.
export const STANDALONE_AUTO = new URLSearchParams(window.location.search).get('view') === 'auto'
