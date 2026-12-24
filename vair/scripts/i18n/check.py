# -*- coding: utf-8 -*-
"""Every string the UI asks for, against every string the dictionary has.

Run from vair/:  python scripts/i18n/check.py

Exits non-zero when a string reaches the interface with no Russian for it. That
is the whole point: a missing translation is invisible in review — the English
shows up and looks deliberate — and it is only ever noticed by the person using
the program in Russian. A translation of a string that is gone ends the run too:
it stays in the dictionary for good otherwise.
"""
import io, os, re, glob, sys

# Say what we found even where the console is cp1251, which is the console this
# is run on: one arrow inside a hint would otherwise end the run in a traceback
# and report nothing at all.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except AttributeError:
    pass

# Every way a literal reaches the dictionary, not only the obvious one:
#   tt('…') / t10(lang, '…')  — the direct call
#   hint('…')                 — the settings helper, which is tt inside a <div>
#   needs="…"                 — a label handed to Dependent, translated there
#   tt0('…')                  — a phrase marked where it is defined and
#                               translated where it is shown (SessionModal)
# Only the first was matched for a long time, so a hint written through the
# helper — which is most of the hints — was never checked at all.
#
# Both quote styles, because both are written: a string containing an apostrophe
# is put in double quotes instead of escaping it.
#
# The trailing comma is not optional cosmetics: prettier puts one after any
# argument it had to wrap onto its own line, which is every string long enough
# to be worth translating. Without it in the pattern the checker quietly skipped
# exactly the strings most likely to be missing a translation.
KEY = re.compile(
    r"(?:\btt0?|\bt10|\bhint)\(\s*(?:lang(?:Ref\.current)?\s*,\s*)?"
    r"(?:'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\")\s*,?\s*\)"
)
NEEDS = re.compile(r"\bneeds=(?:\"([^\"]*)\"|'([^']*)')")
# A description handed to <Hint> as a prop rather than called: `en="…"`,
# `en={'…'}` and the same as an object property. It is named `en` because it
# holds the English source — the key — and is translated where it is drawn.
STR = r"(?:'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\")"
PROP = re.compile(r"\ben\s*[:=]\s*\{?\s*" + STR)
# One choice of a multiple-choice setting: opt('name', 'what it does'). Both
# halves are shown, so both need Russian. Its sibling ex('germany+ws+tls', '…')
# is a worked example, and only the right half is prose — the left one is what
# the user types, and asking for a Russian translation of it would be a bug in
# the checker rather than in the interface.
#
# A third argument marks the default choice; it is a flag, not text.
OPT = re.compile(r"\bopt\(\s*" + STR + r"\s*,\s*" + STR + r"\s*(?:,\s*(?:true|false))?\s*,?\s*\)", re.S)
# The two states of a switch: whenOn('…') / whenOff('…', true). One string each,
# the same optional flag.
STATE = re.compile(r"\bwhen(?:On|Off)\(\s*" + STR + r"\s*(?:,\s*(?:true|false))?\s*,?\s*\)", re.S)
# hint('…', [states]) — the description followed by its states. KEY only sees a
# hint with nothing after the string.
HINT = re.compile(r"\bhint\(\s*" + STR + r"\s*,\s*\[", re.S)
EX = re.compile(r"\bex\(\s*(?:'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")\s*,\s*" + STR + r"\s*,?\s*\)", re.S)
DICT = re.compile(r'\n    "((?:[^"\\]|\\.)*)"\s*:')

def unescape(k):
    # \' and \" in the source are just the character at runtime.
    return k.replace(chr(92) + chr(39), chr(39)).replace(chr(92) + chr(34), chr(34))


used = {}
UI = ""
for f in sorted(glob.glob("frontend/src/**/*.ts*", recursive=True)):
    if f.endswith("i18n.ts"):
        continue
    s = io.open(f, encoding="utf-8").read()
    UI += s + "\n"
    for pat in (KEY, NEEDS, PROP, OPT, EX, STATE, HINT):
        for m in pat.finditer(s):
            # Each literal is one quoted group of the pair the pattern offers;
            # opt() offers two pairs, and both are keys.
            gs = m.groups()
            for a, b in zip(gs[0::2], gs[1::2]):
                k = a if a is not None else b
                # A value with no words in it — a port, a range, an empty
                # description — reads the same in every language.
                if k is not None and re.search("[A-Za-z]", k):
                    used.setdefault(unescape(k), set()).add(f.replace("\\", "/").split("/")[-1])

raw = DICT.findall(io.open("frontend/src/i18n.ts", encoding="utf-8").read())
have = {k.replace(chr(92) + chr(34), chr(34)).replace(chr(92) + chr(39), chr(39)) for k in raw}
# "Sources" is deliberately the same word in both languages.
have.add("Sources")
missing = sorted(k for k in used if k not in have)

print("used %d, in dictionary %d, missing %d" % (len(used), len(have), len(missing)))
for m in missing:
    print("  [%s] %s" % (",".join(sorted(used[m])), m))

# The program's own sentences — why a connection ended, what the session panel
# says — come from Go as fixed English phrases, and the interface knows them
# word for word (reasons.ts, SessionModal.tsx). One reworded there and not here
# is shown in English, and nothing says so.
GO = ""
for root in ("core", "internal", "helper"):
    for folder, _, names in os.walk(root):
        for n in names:
            if n.endswith(".go") and not n.endswith("_test.go"):
                GO += io.open(os.path.join(folder, n), encoding="utf-8").read() + "\n"
GO = unescape(re.sub(r'"\s*\+\s*"', "", GO))
# Rows of the connection log written by earlier versions, and the reason put
# together from two halves (autoconnect.go endChain).
NOT_IN_GO = {
    "auto: probe failed",
    "auto: the candidate tabs changed",
    "the chain stopped responding — connection closed (auto-connect does not rebuild a chain)",
}
src = io.open("frontend/src/reasons.ts", encoding="utf-8").read()
said = [a or b for a, b in re.findall(r"^\s+" + STR + r":\s*tt\(", src, re.M)]
src = io.open("frontend/src/SessionModal.tsx", encoding="utf-8").read()
said += [a or b for a, b in re.findall(r"\btt0\(\s*" + STR, src)]
gone = sorted(k for k in map(unescape, said) if k not in GO and k not in NOT_IN_GO)
for k in gone:
    print("  no longer said by the program: " + k)

# A translation nothing asks for: its string is no longer written anywhere, in
# the interface or in Go, where a reason may go on with ": " and the details.
said_in = unescape(UI) + GO
unused = sorted(
    k for k in have
    if not any(q + k + q in said_in for q in "'\"`") and '"' + k + ": " not in said_in
)
for k in unused:
    print("  translated but not used: " + k)

raise SystemExit(1 if missing or gone or unused else 0)
