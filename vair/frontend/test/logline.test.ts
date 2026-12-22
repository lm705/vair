import assert from 'node:assert/strict'
import { test } from 'node:test'
import { joinLog } from '../src/logline.ts'

const lines = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => ({ n: from + i }))
const ns = (ls: { n: number }[]) => ls.map((l) => l.n)

test('a line in the buffer and in a batch is shown once', () => {
  assert.deepEqual(ns(joinLog(lines(1, 5), lines(4, 7), 100)), [1, 2, 3, 4, 5, 6, 7])
})
test('lines that came before the buffer stay after it', () => {
  const come = joinLog([] as { n: number }[], lines(6, 8), 100)
  assert.deepEqual(ns(joinLog(lines(1, 6), come, 100)), [1, 2, 3, 4, 5, 6, 7, 8])
})
test('the oldest lines go past the limit, and nothing new changes nothing', () => {
  assert.deepEqual(ns(joinLog(lines(1, 5), lines(6, 8), 4)), [5, 6, 7, 8])
  const have = lines(1, 5)
  assert.equal(joinLog(have, lines(2, 5), 100), have)
})
