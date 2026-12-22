import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dropText, privilegeErrText } from '../src/reasons.ts'

const tt = (s: string) => '<' + s + '>' // what goes through the dictionary

test('what a drop came to', () => {
  assert.equal(dropText({ files: 2, sources: 1, seen: 3, skipped: 1 }, tt), '<Imported> — <files>: 2, <sources>: 1 / 3, <not read>: 1')
  assert.equal(dropText({ files: 0, sources: 0, seen: 0, skipped: 2 }, tt), '<Nothing to import> — <not read>: 2')
  assert.equal(dropText({ files: 0, sources: 0, seen: 0, skipped: 0 }, tt), '<Nothing to import>')
  assert.equal(dropText({ refused: true }, tt), "<Files can't be added to the SOURCES tab>")
})

// The sentences of core EnsurePrivilege: each is recognised, and none is shown
// as the program wrote it.
test('why the service could not be installed', () => {
  for (const [said, shown] of [
    ['the Vair helper service is missing from C:\\Program Files\\Vair — reinstall Vair', '<The Vair service is missing. Reinstall Vair.>'],
    ['the Vair helper service is not repaired from a folder other accounts can change (D:\\x) — reinstall Vair', "<Vair's service folder can be changed by other accounts>. <Reinstall Vair.>"],
    ['the Vair helper service could not be repaired: exit status 1', '<The Vair service could not be repaired> (exit status 1)'],
    ['could not start the elevation helper: denied', '<Vair could not be restarted as administrator> (denied)'],
    ['no pkexec on this system — install the helper by hand: sudo /usr/x', '<This system has no pkexec. Install the Vair service by hand>: sudo /usr/x'],
    ['the installation was cancelled', '<The installation was cancelled>'],
    ['the installer finished but /run/x.sock never appeared — check: journalctl -u vair-helper', '<The installer finished, but the Vair service did not start. Check>: journalctl -u vair-helper'],
  ])
    assert.equal(privilegeErrText(said, tt), shown)
})
