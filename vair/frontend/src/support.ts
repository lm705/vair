// supportURL is the README section "Support" / «Поддержка», in the language of
// the interface. The addresses stay in one place: a copy inside the program
// would go on showing old ones for as long as it is installed. HEAD is the
// repository's default branch.
export function supportURL(lang: string): string {
  const repo = 'https://github.com/lm705/vair'
  // README.md is on the repository's own page, which opens at the section in a
  // window of any width. A file's page lands below it in a narrow one: GitHub
  // lays the text out again after it has scrolled.
  if (lang === 'ru') return repo + '?tab=readme-ov-file#' + encodeURIComponent('поддержка')
  return repo + '/blob/HEAD/README_EN.md#support'
}
