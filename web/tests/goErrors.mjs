// Reads the error answers of the server out of its Go source, for
// tests/serverTexts.test.mjs: the codes, the sentences and who sends them.
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { listFiles } from './i18nScan.mjs'

export const SERVER = join('..', 'server', 'internal')
export const missing = !existsSync(SERVER) && 'the server source is not here'

// HOLE stands for what the server fills in, and for the end of a literal.
const HOLE = '\u0000'

// A comment, a rune, or a string ("" or ``).
const TOKEN = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|'(?:[^'\\\n]|\\.)+'|"(?:[^"\\\n]|\\.)*"|`[^`]*`/g

function unquote(lit) {
  if (lit[0] === '`') return lit.slice(1, -1)
  try {
    return JSON.parse(lit)
  } catch {
    return lit.slice(1, -1) // an escape only Go has
  }
}

// goFiles: every file of the server that is not a test.
export function goFiles() {
  return listFiles(SERVER, '.go')
    .filter((f) => !f.endsWith('_test.go') && !/f2btest/.test(f))
    .map((f) => ({ name: f.split(/[\\/]/).pop(), src: readFileSync(f, 'utf8') }))
}

// literalText joins all strings of the source, each between two HOLEs and
// with its verbs (%s, %d, …) as one, so that a piece of a sentence is found
// only where it stands between such ends.
export function literalText(files) {
  const out = []
  for (const { src } of files) {
    for (const [t] of src.matchAll(TOKEN)) {
      if (t[0] !== '"' && t[0] !== '`') continue
      const s = unquote(t).replace(/%q/g, `"${HOLE}"`).replace(/%[a-z]/g, HOLE)
      out.push(HOLE + s + HOLE)
    }
  }
  return out.join('\n')
}

// hasSentence: whether the source holds every piece of a sentence that is
// written with {{name}} for what the server fills in. A piece may be joined
// of several, at a colon or a semicolon.
export function hasSentence(text, sentence) {
  const has = (p) => [p, p.replace(/^: |: $/g, '')].some((end) => !end.trim() || text.includes(HOLE + end + HOLE))
  return sentence.split(/\{\{\w+\}\}/).every((piece) => has(piece) || piece.split(/(?<=: )|(?=; )/).every(has))
}

// splitTop splits Go code at a separator outside of strings and brackets.
function splitTop(code, separator) {
  const plain = code.replace(TOKEN, (t) => '_'.repeat(t.length))
  const parts = []
  let depth = 0
  let from = 0
  for (let i = 0; i < plain.length; i++) {
    if ('([{'.includes(plain[i])) depth++
    else if (')]}'.includes(plain[i])) depth--
    else if (plain[i] === separator && depth === 0) {
      parts.push(code.slice(from, i).trim())
      from = i + 1
    }
  }
  return [...parts, code.slice(from).trim()].filter(Boolean)
}

// errorNames maps the errors declared by name to what they say.
function errorNames(files) {
  const named = files.flatMap(({ src }) => [...src.matchAll(/(\w+)\s*= errors\.New\(("(?:[^"\\\n]|\\.)*")\)/g)])
  return new Map(named.map((m) => [m[1], unquote(m[2])]))
}

// sentence is what a Go expression says, with a sample for every part the
// server fills in: "x", 7 for a number, ": x" for a reason that is added to
// what stands before it. undefined: nothing of its own.
export function sentence(expr, named = new Map()) {
  const call = /^(?:fmt\.(Sprintf|Errorf)|errors\.New)\(([\s\S]*)\)$/.exec(expr)
  const args = call ? splitTop(call[2], ',') : [expr]
  const parts = splitTop(args[0], '+')
  if (!parts.some((p) => /^["`]/.test(p))) return undefined
  const said = parts.map((p) => (/^["`]/.test(p) ? unquote(p) : 'x')).join('')
  if (!call?.[1]) return said
  let arg = 0
  let end = -1 // of the part filled in before
  return said.replace(/%([a-z])/g, (part, verb, at) => {
    const name = args[++arg]?.replace(/^\w+\./, '')
    const sample = { q: '"x"', d: '7', w: named.get(name) ?? 'x' }[verb] ?? 'x'
    const added = verb === 's' && (at === end || /\w/.test(said[at - 1] ?? ''))
    end = at + part.length
    return added ? `: ${sample}` : sample
  })
}

function lineOf(src, index) {
  return src.slice(0, index).split('\n').length
}

function functionAt(src, index) {
  return [...src.slice(0, index).matchAll(/^func (?:\([^)]*\) )?(\w+)/gm)].pop()?.[1]
}

// calls lists the calls of a function: the arguments and where it stands.
function calls({ name, src }, fn) {
  const out = []
  for (const m of src.matchAll(new RegExp(`(?<!func )\\b${fn.replace('.', '\\.')}\\(`, 'g'))) {
    const from = m.index + m[0].length
    const plain = src.slice(from).replace(TOKEN, (t) => '_'.repeat(t.length))
    let depth = 1
    let i = 0
    for (; depth > 0; i++) depth += '([{'.includes(plain[i]) ? 1 : ')]}'.includes(plain[i]) ? -1 : 0
    out.push({
      args: splitTop(src.slice(from, from + i - 1), ','),
      at: `${name}:${lineOf(src, m.index)}`,
      by: functionAt(src, m.index),
    })
  }
  return out
}

// answers lists every error answer: status, code (as Go code when it is
// chosen at run time) and message.
export function answers(files) {
  return files.flatMap((f) => [
    ...calls(f, 'errorResponse').map(({ args: [, status, message], ...c }) => ({ ...c, status, message })),
    ...calls(f, 'errorWithCode').map(({ args: [, status, code, message], ...c }) => ({ ...c, status, code, message })),
  ])
}

// sentencesOf lists what the named functions ("file.go:function") say.
export function sentencesOf(files, functions) {
  const out = []
  const found = new Set()
  const named = errorNames(files)
  for (const f of files) {
    const own = (index) => functions.includes(`${f.name}:${functionAt(f.src, index)}`)
    for (const m of f.src.matchAll(/^func (?:\([^)]*\) )?(\w+)/gm)) {
      if (functions.includes(`${f.name}:${m[1]}`)) found.add(`${f.name}:${m[1]}`)
    }
    for (const m of f.src.matchAll(/\b(?:fmt\.(?:Errorf|Sprintf)|errors\.New)\(/g)) {
      if (!own(m.index)) continue
      const [c] = calls({ name: f.name, src: f.src.slice(m.index) }, m[0].slice(0, -1))
      const said = sentence(m[0] + c.args.join(', ') + ')', named)
      if (said) out.push({ said, at: `${f.name}:${lineOf(f.src, m.index)}` })
    }
    // "return false, reason": a refusal that is no Go error
    for (const m of f.src.matchAll(/\breturn false, ("[^\n]+)/g)) {
      if (own(m.index)) out.push({ said: sentence(m[1]), at: `${f.name}:${lineOf(f.src, m.index)}` })
    }
  }
  const gone = functions.filter((fn) => !found.has(fn))
  if (gone.length) throw new Error(`no such functions in the server source: ${gone.join(', ')}`)
  return out
}
