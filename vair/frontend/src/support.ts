// supportURL is the README section "Support" / «Поддержка», in the language of
// the interface. The addresses stay in one place: a copy inside the program
// would go on showing old ones for as long as it is installed. HEAD is the
// repository's default branch.
export function supportURL(lang: string): string {
  const [file, anchor] = lang === 'ru' ? ['README.md', 'поддержка'] : ['README_EN.md', 'support']
  return 'https://github.com/lm705/vair/blob/HEAD/' + file + '#' + encodeURIComponent(anchor)
}
