import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

// Dark mode: text without a colour of its own takes the body's, and a dark
// tone needs a lighter one for dark surfaces.
const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8')

test('the body sets a light text colour in dark mode', () => {
  const body = html.match(/<body class="([^"]*)"/)?.[1].split(/\s+/) ?? []
  assert.ok(body.includes('dark:bg-gray-900'))
  assert.ok(body.includes('dark:text-gray-100'))
})

// Too dark on gray-800 and gray-900 surfaces; amber, green and orange 600 are readable.
const TOO_DARK = /^text-((red|blue|purple|primary)-600|[a-z]+-[789]00)$/

// The class strings with a dark tone that nothing lightens in dark mode.
function unreadable(source) {
  const found = []
  for (const [, , text] of source.matchAll(/(["'`])((?:(?!\1)[^\n])*)\1/g)) {
    const classes = text.split(/\s+/)
    if (!classes.some((c) => TOO_DARK.test(c))) continue
    if (classes.some((c) => c.startsWith('dark:text-'))) continue
    const icon = classes.some((c) => /^[wh]-[\d.]+$/.test(c))
    const alwaysLight =
      classes.some((c) => /^bg-[a-z]+-(50|100|200)$/.test(c)) &&
      !classes.some((c) => c.startsWith('dark:bg-'))
    if (!icon && !alwaysLight) found.push(text)
  }
  return found
}

test('the scan finds a dark tone and accepts a lightened one', () => {
  assert.equal(unreadable(`<p className="text-sm text-amber-800">`).length, 1)
  assert.equal(unreadable(`<p className="bg-red-50 text-red-700 dark:bg-red-900/20">`).length, 1)
  assert.equal(unreadable(`<p className="text-red-600 dark:text-red-400">`).length, 0)
  assert.equal(unreadable(`<p className="bg-red-100 text-red-700">`).length, 0)
})

// Muted grey: gray-500 is about 3:1 on gray-800, so it goes with gray-400 in
// dark mode. Looks at each quoted part by itself: a template literal can hold
// several, and a lighter tone in one does not help the others.
function paleGrey(source) {
  const found = source.match(/(?<!\S)dark:text-gray-[5-9]00\b/g) ?? []
  for (const part of source.split(/["'`\n]/)) {
    const classes = part.split(/\s+/)
    if (!classes.some((c) => /^text-gray-[56]00$/.test(c))) continue
    if (!classes.some((c) => c.startsWith('dark:text-'))) found.push(part)
    // dark:text-* wins over a plain hover:text-*
    else if (classes.some((c) => c.startsWith('hover:text-')) && !classes.some((c) => c.startsWith('dark:hover:text-')))
      found.push(part)
  }
  return found
}

test('the scan finds muted grey without a lighter tone', () => {
  assert.equal(paleGrey(`<p className="text-sm text-gray-500">`).length, 1)
  assert.equal(paleGrey("className={`text-sm ${a ? 'text-gray-500' : 'text-red-600 dark:text-red-400'}`}").length, 1)
  assert.equal(paleGrey(`<b className="text-gray-500 hover:text-gray-700 dark:text-gray-400">`).length, 1)
  assert.equal(paleGrey(`<b className="text-gray-400 dark:text-gray-500">`).length, 1)
  assert.equal(paleGrey(`<p className="text-gray-500 dark:text-gray-400">`).length, 0)
})

// Every match in src, as "file: classes".
function scan(find) {
  const src = new URL('../src/', import.meta.url)
  return readdirSync(src, { recursive: true })
    .filter((f) => f.endsWith('.tsx'))
    .flatMap((f) => find(readFileSync(new URL(join(f).replaceAll('\\', '/'), src), 'utf8')).map((c) => `${f}: ${c}`))
}

test('no text keeps a dark tone in dark mode', () => {
  assert.deepEqual(scan(unreadable), [])
})

test('muted grey text is lighter in dark mode', () => {
  assert.deepEqual(scan(paleGrey), [])
})

// A light hover background under light dark-mode text: unreadable while hovered.
test('a light hover background has a dark mode one', () => {
  const lightHover = (source) =>
    source
      .split(/["'`\n]/)
      .filter((part) => /(?<!\S)hover:bg-([a-z]+-(50|100|200|300)|white)\b/.test(part) && !part.includes('dark:hover:bg-'))
  assert.equal(lightHover('"bg-gray-200 hover:bg-gray-300 dark:bg-gray-700"').length, 1)
  assert.deepEqual(scan(lightHover), [])
})
