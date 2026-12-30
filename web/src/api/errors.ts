import { findSentence, withoutFrame } from './serverTexts.ts'

// readBody returns the code and the message of an error body:
// {"error":{"code","message"}}, or {"error":"message"} from an old server.
// A request made for a text gets the JSON as a text.
function readBody(data: unknown): { code?: string; message?: string } {
  if (typeof data === 'string') {
    try {
      return readBody(JSON.parse(data))
    } catch {
      return {}
    }
  }
  const error = (data as { error?: unknown } | null | undefined)?.error
  if (typeof error === 'string') return { message: error }
  if (!error || typeof error !== 'object') return {}
  const { code, message } = error as { code?: unknown; message?: unknown }
  return {
    code: typeof code === 'string' ? code : undefined,
    message: typeof message === 'string' ? message : undefined,
  }
}

type Failure = { code?: unknown; response?: { status?: number; data?: unknown } } | undefined

// errorBodyCode returns the stable code of an error answer carried by an
// axios error, if there is one.
export function errorBodyCode(err: unknown): string | undefined {
  return readBody((err as Failure)?.response?.data).code
}

// unpackErrorBody: a request made for a file gets the error body as a file
// too. Read it as text, so its code and message are found.
export async function unpackErrorBody(err: unknown): Promise<void> {
  const response = (err as Failure)?.response
  if (response?.data instanceof Blob) response.data = await response.data.text()
}

// translate finds a text in the panel's language: apiErrors by the code of an
// error, serverTexts by a sentence of the server. A hook that src/i18n sets,
// so this file runs in web/tests.
type Translator = (key: string, params?: Record<string, string>) => string | undefined
let translate: Translator | undefined

export function setErrorTranslator(fn: Translator | undefined) {
  translate = fn
}

// translated is a sentence of the server in the panel's language, if the
// panel knows it. A reason inside it is translated as well.
function translated(said: string): string | undefined {
  const found = findSentence(said) ?? findSentence(withoutFrame(said))
  if (!found) return undefined
  const { key, params } = found
  if (params.why) params.why = serverText(params.why)
  return translate?.(`serverTexts:${key}`, params)
}

// serverText shows what the server says in the panel's language. What the
// panel does not know stays as it is: the output of a program, the answer of
// another server.
export function serverText(said: string): string {
  return translated(said) ?? said
}

// The panel's nginx answers itself, without a body, when the server behind it
// does not.
const NO_BODY: Record<number, string> = { 502: 'unavailable', 503: 'unavailable', 504: 'timeout' }

// Axios errors of a request that reached nobody.
const NO_ANSWER = ['ERR_NETWORK', 'ECONNABORTED', 'ETIMEDOUT']

// apiErrorMessage says in the panel's language what went wrong: the sentence
// of the server when the panel knows it, else the text of the error code,
// with the server's own words as the cause where the code alone would hide
// them ("<code>_cause"). An error nobody has a text for shows the message of
// the server, an answer without one shows fallback.
export function apiErrorMessage(err: unknown, fallback: string): string {
  const { response, code: failure } = (err ?? {}) as NonNullable<Failure>
  if (!response) {
    const text = NO_ANSWER.includes(String(failure)) && translate?.('apiErrors:no_connection')
    return text || (err instanceof Error && err.message) || fallback
  }
  const { code = NO_BODY[response.status ?? 0], message = '' } = readBody(response.data)
  const cause = causeOf(code, message)
  return (
    translated(message) ||
    (code && cause && translate?.(`apiErrors:${code}_cause`, { cause })) ||
    (code && translate?.(`apiErrors:${code}`)) ||
    message ||
    fallback
  )
}

// causeOf is what a message adds to the text of its code. "failed to read
// the node" adds nothing: the title of the toast says what did not work.
function causeOf(code: string | undefined, message: string): string {
  return code === 'internal_error' && !message.includes(': ') ? '' : withoutFrame(message)
}
