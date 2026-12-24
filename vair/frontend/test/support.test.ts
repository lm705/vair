import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { supportURL } from '../src/support.ts'

// An installed copy keeps this address, so a heading renamed in the README
// would leave "Support Vair" opening the top of the page.
test('the support link names a section the README has', () => {
  for (const lang of ['ru', 'en']) {
    const url = new URL(supportURL(lang))
    // The repository's own page shows README.md.
    const file = url.pathname.split('/')[5] ?? 'README.md'
    const text = readFileSync(new URL('../../../' + file, import.meta.url), 'utf8')
    const anchors = [...text.matchAll(/^#+ +(.+?)\s*$/gm)].map((m) => m[1].toLowerCase().replaceAll(' ', '-'))
    assert.ok(anchors.includes(decodeURIComponent(url.hash.slice(1))), file + url.hash)
  }
})
