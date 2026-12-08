// The main table's columns as a tab arranges them: which it shows, in what
// order, and how wide the user dragged them.
//
// What is shown and the order are settings (table_columns, one entry per tab):
// they are a choice about the tab and survive a reinstall. The widths are this
// window's own, kept in localStorage per tab: they depend on the screen, and a
// width dragged on a monitor must not arrive on a phone in remote control.

// The columns by the class their cells carry, in their default order.
export const COL_IDS = ['ci', 'cpr', 'cn', 'ch', 'ct', 'cs', 'cp2', 'cst', 'csp', 'cip', 'ca']

// Their headings — English, like every heading of the main window.
export const COL_LABEL: Record<string, string> = {
  ci: '#',
  cpr: 'Type',
  cn: 'Name',
  ch: 'Host',
  ct: 'Transport',
  cs: 'Security',
  cp2: 'Ping',
  cst: 'Stability',
  csp: 'Speed',
  cip: 'Exit IP',
  ca: 'Actions',
}

// NAME and ACTIONS stay: a row with no name says nothing, one with no buttons
// can do nothing.
export const COL_LOCKED = new Set(['cn', 'ca'])

// A dragged width, in ch so it follows the font-size setting.
export const COL_MIN_CH = 3
export const COL_MAX_CH = 90

export type TabColumns = { hidden?: string[]; order?: string[] }

// orderColumns is a tab's order made whole: its known columns in its order,
// then any it does not name in the default order, ACTIONS always last.
export function orderColumns(order?: string[]): string[] {
  const out: string[] = []
  for (const id of order || []) if (COL_IDS.includes(id) && id !== 'ca' && !out.includes(id)) out.push(id)
  for (const id of COL_IDS) if (id !== 'ca' && !out.includes(id)) out.push(id)
  out.push('ca')
  return out
}

// hiddenColumns is a tab's hidden set, with the locked and the unknown left out.
export function hiddenColumns(hidden?: string[]): Set<string> {
  return new Set((hidden || []).filter((id) => COL_IDS.includes(id) && !COL_LOCKED.has(id)))
}

const WIDTH_KEY = 'table.colw.v1'

export type ColWidths = Record<string, Record<string, number>>

export function loadColWidths(): ColWidths {
  try {
    const v = JSON.parse(localStorage.getItem(WIDTH_KEY) || '{}')
    return v && typeof v === 'object' && !Array.isArray(v) ? v : {}
  } catch {
    return {}
  }
}

export function saveColWidths(v: ColWidths) {
  try {
    localStorage.setItem(WIDTH_KEY, JSON.stringify(v))
  } catch {
    // A window that cannot store keeps its widths until it closes.
  }
}
