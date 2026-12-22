// npm test   (Node reads TypeScript by itself)
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { RowStore, WINDOW } from '../src/app/rowstore.ts'

const row = (index: number, name = 'n' + index): any => ({ index, name, raw: 'vless://' + name, ping: 0 })
const rows = (from: number, n: number) => Array.from({ length: n }, (_, i) => row(from + i))
const left = { total: 0, stats: null }

// open enters a view and lands the first window of it.
function open(s: RowStore, tab: string, view: string, got = rows(0, 3)) {
  s.enter(tab, view, left)
  for (const w of s.wanted(0, 10)) s.land(w, s.seq, tab, got)
}

test('a window is asked for once', () => {
  const s = new RowStore()
  s.enter('a', 'v1', left)
  assert.deepEqual(s.wanted(0, WINDOW + 5), [0, WINDOW])
  assert.deepEqual(s.wanted(0, WINDOW + 5), [])
  s.land(0, s.seq, 'a', rows(0, 3))
  assert.deepEqual(s.wanted(0, 5), [])
  const gen = s.gen
  s.enter('a', 'v1', left) // the data changed: asked for again
  assert.notEqual(s.gen, gen)
  assert.deepEqual(s.wanted(0, 5), [0])
})

test('an answer for a view that is gone is dropped', () => {
  const s = new RowStore()
  s.enter('a', 'v1', left)
  s.wanted(0, 5)
  const old = s.seq
  s.enter('a', 'v2', left)
  assert.deepEqual(s.wanted(0, 5), [0])
  assert.equal(s.land(0, old, 'a', rows(0, 3)), false)
  assert.equal(s.rows.size, 0)
  assert.deepEqual(s.wanted(0, 5), [], 'the newer request is still on its way')
})

test('a reload does not drop what is on its way', () => {
  const s = new RowStore()
  s.enter('a', 'v1', left)
  s.wanted(0, 5)
  const seq = s.seq
  s.enter('a', 'v1', left)
  assert.equal(s.land(0, seq, 'a', rows(0, 3)), true)
})

test('the rows of the view before stay, and count as stale', () => {
  const s = new RowStore()
  open(s, 'a', 'v1')
  s.enter('a', 'v2', left)
  assert.equal(s.rows.size, 3)
  assert.equal(s.stale(s.rows.get(0)!), true)
  s.wanted(0, 5)
  s.land(0, s.seq, 'a', rows(0, 1))
  assert.equal(s.stale(s.rows.get(0)!), false)
  assert.equal(s.rows.size, 1, 'a short window ends the list')
})

test('a tab seen before comes back as it was, under the same view only', () => {
  const s = new RowStore()
  open(s, 'a', 'a|v1')
  let r = s.enter('b', 'b|v1', { total: 3, stats: { ok: 1 } })
  assert.equal(r.switched, true)
  assert.equal(r.kept, null)
  assert.equal(s.rows.size, 0)
  r = s.enter('a', 'a|v1', left)
  assert.equal(r.kept?.total, 3)
  assert.equal(s.rows.size, 3)
  assert.equal(s.stale(s.rows.get(0)!), false)
  assert.deepEqual(s.wanted(0, 5), [0], 'painted, and asked for again')

  s.enter('b', 'b|v1', { total: 3, stats: null })
  r = s.enter('a', 'a|v2', left)
  assert.equal(r.kept, null)
  assert.equal(s.rows.size, 0)
})

test('forget: a tab changed in the background is not painted from memory', () => {
  const s = new RowStore()
  open(s, 'a', 'a|v1')
  s.enter('b', 'b|v1', left)
  s.forget('a')
  assert.equal(s.enter('a', 'a|v1', left).kept, null)
})

test('rows away from the screen go with a reload', () => {
  const s = new RowStore()
  s.enter('a', 'v1', left)
  for (const w of s.wanted(0, 3 * WINDOW)) s.land(w, s.seq, 'a', rows(w, WINDOW))
  s.wanted(2 * WINDOW, 2 * WINDOW + 5) // scrolled to the third window
  s.enter('a', 'v1', left)
  assert.equal(s.rows.size, WINDOW)
  assert.ok(s.rows.has(2 * WINDOW))
})

test('patch puts a result onto its row and tells the table', () => {
  const s = new RowStore()
  open(s, 'a', 'v1')
  let told = 0
  s.subscribe(() => told++)
  const before = s.rows.get(1)
  const other = s.rows.get(2)
  s.patch({ index: 1, delay: 42, ping_status: 'ok' })
  assert.equal(s.rows.get(1)?.ping, 42)
  assert.equal(s.rows.get(1)?.name, 'n1', 'what the result does not say is kept')
  assert.notEqual(s.rows.get(1), before, 'a new object: the row is behind memo')
  assert.equal(s.rows.get(2), other)
  assert.equal(told, 1)
  s.patch({ index: 77, delay: 1 })
  assert.equal(told, 1)
})
