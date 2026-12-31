// What the login page does with the server's answer. A user with two-step
// login signs in twice over: the password first, then a code from the
// authenticator app (or a recovery code). Pure, so tests/loginStep.test.mjs
// runs it in Node.

export type LoginOutcome =
  | 'signed_in'
  | 'need_code' // the password was right; ask for the code now
  | 'wrong_code' // stay on the code step and say so
  | 'error' // show the message and stay where we are

export function loginOutcome(status: number, code: string | undefined): LoginOutcome {
  if (status >= 200 && status < 300) return 'signed_in'
  if (status === 401 && code === 'two_factor_required') return 'need_code'
  if (status === 401 && code === 'invalid_two_factor_code') return 'wrong_code'
  return 'error'
}

// groupSecret shows an authenticator secret in groups of four, as apps do
// when it is typed by hand.
export function groupSecret(secret: string): string {
  return (secret.match(/.{1,4}/g) ?? []).join(' ')
}

// recoveryCodesText is the file a user downloads: one code per line with a
// heading that says what they are for.
export function recoveryCodesText(
  heading: string,
  username: string,
  codes: readonly string[]
): string {
  return [`${heading} (${username})`, '', ...codes, ''].join('\n')
}
