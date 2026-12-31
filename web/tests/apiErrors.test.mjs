import assert from 'node:assert/strict'
import { afterEach, test } from 'node:test'
import {
  apiErrorMessage,
  errorBodyCode,
  serverText,
  setErrorTranslator,
  unpackErrorBody,
} from '../src/api/errors.ts'
import { translator } from './i18nScan.mjs'

// The panel shows an error in its own language: a sentence of the server it
// knows (serverTexts), else the text of the error code (apiErrors). What
// nobody has a text for keeps the server's English words.

const answer = (code, message, status = 400) => ({ response: { status, data: { error: { code, message } } } })

const IN = { en: translator('en'), az: translator('az') }

afterEach(() => setErrorTranslator(undefined))

// inBoth checks what a person reads, in English and in Azerbaijani.
function inBoth(err, en, az) {
  for (const [lang, want] of [['en', en], ['az', az]]) {
    setErrorTranslator(IN[lang])
    assert.equal(apiErrorMessage(err, 'fallback'), want, lang)
  }
}

test('a known error code is shown in the panel language', () => {
  setErrorTranslator((key) => (key === 'apiErrors:dns_is_hub' ? 'hub ünvanı olmaz' : undefined))
  assert.equal(apiErrorMessage(answer('dns_is_hub', '10.10.0.1 is the hub'), 'x'), 'hub ünvanı olmaz')
  assert.equal(apiErrorMessage(answer('other_code', 'server text'), 'x'), 'server text')
  setErrorTranslator(undefined)
  assert.equal(apiErrorMessage(answer('dns_is_hub', 'server text'), 'x'), 'server text')
})

test('where one code stands for several mistakes, the sentence says which', () => {
  inBoth(
    answer('bad_request', 'port 3007 is reserved for VPN-only admin services'),
    'Port 3007 belongs to the panel, its API or its database. These are reached only through the admin VPN, so the port cannot be opened here.',
    '3007 portu panelə, onun API-sinə və ya verilənlər bazasına aiddir. Bunlara yalnız admin VPN ilə daxil olunur, ona görə bu port burada açılmır.'
  )
  inBoth(
    answer('bad_request', 'invalid port range 9000-8000'),
    '9000-8000 is not a port range. Write the smaller port first; both are from 1 to 65535.',
    '9000-8000 port aralığı deyil. Əvvəl kiçik portu yazın; hər ikisi 1 ilə 65535 arasında olmalıdır.'
  )
  inBoth(
    answer('firewall_rejected', 'firewall change rejected: IP rule 4f0c-11 would block the current session from 10.99.0.3', 409),
    'This would block 10.99.0.3: you or another admin are connected from it.',
    'Bu, 10.99.0.3 ünvanını bloklayardı: siz və ya başqa admin həmin ünvandan qoşulub.'
  )
})

test('a role is told what it lacks, with the words of the settings page', () => {
  inBoth(
    answer('forbidden', 'your role (viewer) cannot do this; it needs operator', 403),
    'Your role does not allow this. The role needed is: Operator.',
    'Rolunuz buna icazə vermir. Lazım olan rol: Operator.'
  )
  inBoth(
    answer('forbidden', 'your role (Support) cannot change vpn_rules', 403),
    'Your role does not give you this right under “VPN rules”. An admin can change the role.',
    'Rolunuz “VPN qaydaları” bölməsində bu hüququ vermir. Rolu admin dəyişə bilər.'
  )
})

test('a reason inside a sentence is translated as well', () => {
  inBoth(
    answer('email_failed', 'email: mail server unreachable: dial tcp: lookup smtp.example.invalid on 10.0.0.1:53: no such host', 502),
    'The mail server cannot be reached: there is no server named smtp.example.invalid.',
    'Poçt serverinə çatmaq olmur: smtp.example.invalid adlı server tapılmadı.'
  )
  inBoth(
    answer('webhook_failed', 'webhook unreachable: dial tcp: lookup hook.example.com on 127.0.0.53:53: server misbehaving', 502),
    'The webhook cannot be reached: the server could not look up the name hook.example.com: the DNS server answered with an error.',
    'Webhook ünvanına çatmaq olmur: server hook.example.com adını DNS-də tapa bilmədi: DNS serveri xəta ilə cavab verdi.'
  )
})

test('what a program or another server says stays as it is, after a translated beginning', () => {
  inBoth(
    answer('email_failed', 'email: login refused: 535 5.7.8 authentication failed', 502),
    'The mail server refused the login. Check the user name and the password. Its answer: 535 5.7.8 authentication failed',
    'Poçt serveri girişi qəbul etmədi. İstifadəçi adını və parolu yoxlayın. Cavabı: 535 5.7.8 authentication failed'
  )
  inBoth(
    answer('firewall_rejected', 'firewall change rejected: nft: syntax error, unexpected comma', 422),
    'The firewall did not accept the change, so nothing was changed. The reason: nft: syntax error, unexpected comma',
    'Firewall dəyişikliyi qəbul etmədi, ona görə heç nə dəyişmədi. Səbəb: nft: syntax error, unexpected comma'
  )
  inBoth(
    answer('internal_error', 'failed to delete rule: iptables: No chain by that name.', 500),
    'The server could not do this: iptables: No chain by that name.',
    'Server bunu edə bilmədi: iptables: No chain by that name.'
  )
})

test('a failure without a reason does not show English words that add nothing', () => {
  inBoth(
    answer('internal_error', 'failed to read the node', 500),
    'The server could not do this. Try again in a moment.',
    'Server bunu edə bilmədi. Bir azdan yenidən cəhd edin.'
  )
})

test('a sentence nobody has a text for is shown, not hidden', () => {
  inBoth(
    answer('bad_request', 'the moon is full'),
    'The server did not accept this: the moon is full',
    'Server bunu qəbul etmədi: the moon is full'
  )
  inBoth(answer('brand_new_code', 'the moon is full'), 'the moon is full', 'the moon is full')
  inBoth({ response: { status: 418, data: '' } }, 'fallback', 'fallback')
  inBoth({ response: { status: 400, data: { error: 'group not found' } } }, 'This group does not exist any more.', 'Bu qrup artıq mövcud deyil.')
})

test('the error of a request for a text or a file is read as well', async () => {
  setErrorTranslator(IN.az)
  const body = JSON.stringify({ error: { code: 'not_found', message: 'private key not found' } })
  const wanted = /^Server bu cihazın açarını saxlamır/
  assert.match(apiErrorMessage({ response: { status: 404, data: body } }, 'x'), wanted)

  const file = { response: { status: 404, data: new Blob([body]) } }
  await unpackErrorBody(file)
  assert.match(apiErrorMessage(file, 'x'), wanted)
  assert.equal(errorBodyCode(file), 'not_found')

  const other = { response: { status: 500, data: { error: { code: 'internal_error' } } } }
  await unpackErrorBody(other)
  await unpackErrorBody(new Error('no answer'))
  assert.equal(errorBodyCode(other), 'internal_error')
})

test('an answer without a body and no answer at all are explained', () => {
  const page = '<html><h1>502 Bad Gateway</h1></html>'
  const gone = [
    'The server does not answer right now; it may be starting again. Try again in a minute.',
    'Server hazırda cavab vermir, yenidən başlayır ola bilər. Bir dəqiqədən sonra yenidən cəhd edin.',
  ]
  inBoth({ response: { status: 502, data: page } }, ...gone)
  inBoth({ response: { status: 503, data: page } }, ...gone)
  inBoth(
    { response: { status: 504, data: page } },
    'The server took too long to answer. The change may have been made: reload the page before you try again.',
    'Server çox gec cavab verdi. Dəyişiklik edilmiş ola bilər: yenidən cəhd etməzdən əvvəl səhifəni yeniləyin.'
  )
  for (const code of ['ERR_NETWORK', 'ECONNABORTED', 'ETIMEDOUT']) {
    inBoth(
      Object.assign(new Error('Network Error'), { code }),
      'The server cannot be reached. Check your internet connection and that the VPN is on.',
      'Serverə çatmaq olmur. İnternet bağlantınızı və VPN-in açıq olduğunu yoxlayın.'
    )
  }
  // an error of the panel itself keeps its own message
  inBoth(new Error('own message'), 'own message', 'own message')
  assert.equal(apiErrorMessage(undefined, 'x'), 'x')
})

test('a reason that is shown on a page is translated, or left as it is', () => {
  setErrorTranslator(IN.az)
  assert.equal(
    serverText('listen udp 10.10.0.1:53: bind: address already in use'),
    'Serverdə 10.10.0.1:53 ünvanını (udp) başqa proqram işlədir.'
  )
  assert.equal(
    serverText('systemctl start wg-quick@wg1 failed: RTNETLINK answers: Operation not supported'),
    'Serverdə “systemctl start wg-quick@wg1” əmri alınmadı: RTNETLINK answers: Operation not supported'
  )
  assert.equal(serverText('RTNETLINK answers: File exists'), 'RTNETLINK answers: File exists')
  assert.equal(serverText(''), '')
})
