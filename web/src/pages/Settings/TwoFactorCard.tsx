import { useQueryClient } from '@tanstack/react-query'
import { Copy, Download, ShieldCheck, ShieldOff } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMe, useTwoFactorDisable, useTwoFactorEnable, useTwoFactorSetup } from '@/api/client'
import { apiErrorMessage } from '@/api/errors'
import { HelpTip } from '@/components/HelpTip'
import { Badge, Button, Card, Input } from '@/components/ui'
import { groupSecret, recoveryCodesText } from '@/lib/loginStep'
import type { TwoFactorSetup } from '@/types'

type Step = 'idle' | 'password' | 'scan' | 'codes' | 'disable'

// TwoFactorCard: two-step login of the own account. Turning it on goes
// password -> scan the QR code -> type a code -> save the recovery codes;
// turning it off asks for the password and a code.
export const TwoFactorCard = () => {
  const { t } = useTranslation('settings')
  const queryClient = useQueryClient()
  const { data: me } = useMe()
  const setup = useTwoFactorSetup()
  const enable = useTwoFactorEnable()
  const disable = useTwoFactorDisable()
  const [step, setStep] = useState<Step>('idle')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [secret, setSecret] = useState<TwoFactorSetup | null>(null)
  const [recovery, setRecovery] = useState<string[]>([])
  const [saved, setSaved] = useState(false)
  const [error, setError] = useState('')

  const enabled = me?.two_factor_enabled ?? false
  const required = me?.two_factor_required ?? false
  const left = me?.recovery_codes_left ?? 0

  const reset = () => {
    setStep('idle')
    setPassword('')
    setCode('')
    setSecret(null)
    setError('')
  }

  const start = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      setSecret(await setup.mutateAsync(password))
      setPassword('')
      setStep('scan')
    } catch (err) {
      setError(apiErrorMessage(err, t('twoFactor.failed')))
    }
  }

  const confirm = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      const result = await enable.mutateAsync(code)
      setRecovery(result.recovery_codes ?? [])
      setSaved(false)
      setCode('')
      setSecret(null)
      setStep('codes')
    } catch (err) {
      setError(apiErrorMessage(err, t('twoFactor.failed')))
    }
  }

  const turnOff = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      await disable.mutateAsync({ password, code })
      reset()
    } catch (err) {
      setError(apiErrorMessage(err, t('twoFactor.failed')))
    }
  }

  // The codes are shown once: the account switches to "on" only after the
  // person says they are saved, so the screen does not change under them.
  const finish = () => {
    setRecovery([])
    setStep('idle')
    queryClient.invalidateQueries({ queryKey: ['me'] })
  }

  const text = recoveryCodesText(t('twoFactor.codesFile'), me?.username ?? '', recovery)
  const download = () => {
    const link = document.createElement('a')
    link.href = `data:text/plain;charset=utf-8,${encodeURIComponent(text)}`
    link.download = 'novusgate-recovery-codes.txt'
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)
  }

  return (
    <Card padding="lg" className="lg:col-span-2">
      <div className="mb-4 flex items-start justify-between gap-3">
        <div className="flex items-start gap-2">
          <ShieldCheck className="mt-0.5 h-5 w-5 text-blue-500" />
          <div>
            <h3 className="text-lg font-semibold">{t('twoFactor.title')}</h3>
            <p className="text-sm text-gray-500 dark:text-gray-400">{t('twoFactor.description')}</p>
          </div>
        </div>
        {step !== 'codes' && (
          <Badge variant={enabled ? 'success' : 'default'} className="shrink-0">
            {enabled ? t('twoFactor.on') : t('twoFactor.off')}
          </Badge>
        )}
      </div>

      {error && (
        <p role="alert" className="mb-3 text-sm text-red-600 dark:text-red-400">
          {error}
        </p>
      )}

      {step === 'idle' && !enabled && (
        <div className="space-y-3">
          {required && (
            <p className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-900/20 dark:text-amber-100">
              {t('twoFactor.requiredNote')}
            </p>
          )}
          <Button onClick={() => setStep('password')}>
            <ShieldCheck className="mr-1 h-4 w-4" />
            {t('twoFactor.turnOn')}
          </Button>
        </div>
      )}

      {step === 'password' && (
        <form onSubmit={start} className="max-w-md space-y-3">
          <Input
            label={t('twoFactor.password')}
            help="helpSettings:twoFactor.password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            autoFocus
          />
          <div className="flex gap-2">
            <Button type="submit" loading={setup.isPending}>
              {t('twoFactor.continue')}
            </Button>
            <Button type="button" variant="secondary" onClick={reset}>
              {t('common:actions.cancel')}
            </Button>
          </div>
        </form>
      )}

      {step === 'scan' && secret && (
        <form onSubmit={confirm} className="space-y-4">
          <ol className="list-decimal space-y-1 pl-5 text-sm text-gray-700 dark:text-gray-300">
            <li>{t('twoFactor.step1')}</li>
            <li>{t('twoFactor.step2')}</li>
            <li>{t('twoFactor.step3')}</li>
          </ol>
          <div className="flex flex-wrap items-start gap-6">
            <img
              src={`data:image/png;base64,${secret.qr_png}`}
              alt={t('twoFactor.qrAlt')}
              width={192}
              height={192}
              className="rounded-lg bg-white p-2"
            />
            <div className="min-w-0 flex-1 space-y-3">
              <div>
                <p className="text-sm text-gray-500 dark:text-gray-400">{t('twoFactor.manual')}</p>
                <code className="mt-1 block break-all rounded bg-gray-100 px-2 py-1 font-mono text-sm dark:bg-gray-700">
                  {groupSecret(secret.secret ?? '')}
                </code>
              </div>
              <div className="max-w-xs">
                <Input
                  label={t('twoFactor.code')}
                  help="helpSettings:twoFactor.code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={7}
                  placeholder="123456"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  required
                  autoFocus
                />
              </div>
            </div>
          </div>
          <div className="flex gap-2">
            <Button type="submit" loading={enable.isPending}>
              {t('twoFactor.confirm')}
            </Button>
            <Button type="button" variant="secondary" onClick={reset}>
              {t('common:actions.cancel')}
            </Button>
          </div>
        </form>
      )}

      {step === 'codes' && (
        <div className="space-y-4">
          <p className="rounded-lg border border-green-300 bg-green-50 p-3 text-sm text-green-900 dark:border-green-700 dark:bg-green-900/20 dark:text-green-100">
            {t('twoFactor.nowOn')}
          </p>
          <div>
            <p className="font-medium">{t('twoFactor.codesTitle')}</p>
            <p className="text-sm text-gray-500 dark:text-gray-400">{t('twoFactor.codesHint')}</p>
          </div>
          <ul className="grid max-w-md grid-cols-2 gap-2 font-mono text-sm">
            {recovery.map((c) => (
              <li key={c} className="rounded bg-gray-100 px-3 py-1.5 text-center dark:bg-gray-700">
                {c}
              </li>
            ))}
          </ul>
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="secondary"
              onClick={() => navigator.clipboard?.writeText(text)}
            >
              <Copy className="mr-1 h-4 w-4" />
              {t('common:actions.copy')}
            </Button>
            <Button type="button" variant="secondary" onClick={download}>
              <Download className="mr-1 h-4 w-4" />
              {t('common:actions.download')}
            </Button>
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input
              data-help="helpSettings:twoFactor.saved"
              type="checkbox"
              checked={saved}
              onChange={(e) => setSaved(e.target.checked)}
            />
            {t('twoFactor.savedCheck')}
            <HelpTip k="helpSettings:twoFactor.saved" />
          </label>
          <Button onClick={finish} disabled={!saved}>
            {t('twoFactor.done')}
          </Button>
        </div>
      )}

      {step === 'idle' && enabled && (
        <div className="space-y-3">
          <p
            className={
              left <= 3
                ? 'text-sm text-amber-700 dark:text-amber-300'
                : 'text-sm text-gray-600 dark:text-gray-300'
            }
          >
            {t('twoFactor.codesLeft', { count: left })}
            {left <= 3 && ` ${t('twoFactor.codesLow')}`}
          </p>
          {required ? (
            <p className="text-sm text-gray-500 dark:text-gray-400">{t('twoFactor.requiredOn')}</p>
          ) : (
            <Button variant="secondary" onClick={() => setStep('disable')}>
              <ShieldOff className="mr-1 h-4 w-4" />
              {t('twoFactor.turnOff')}
            </Button>
          )}
        </div>
      )}

      {step === 'disable' && (
        <form onSubmit={turnOff} className="max-w-md space-y-3">
          <p className="text-sm text-gray-600 dark:text-gray-300">{t('twoFactor.turnOffHint')}</p>
          <Input
            label={t('twoFactor.password')}
            help="helpSettings:twoFactor.disablePassword"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            autoFocus
          />
          <Input
            label={t('twoFactor.codeOrRecovery')}
            help="helpSettings:twoFactor.disableCode"
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            required
          />
          <div className="flex gap-2">
            <Button type="submit" variant="danger" loading={disable.isPending}>
              {t('twoFactor.turnOff')}
            </Button>
            <Button type="button" variant="secondary" onClick={reset}>
              {t('common:actions.cancel')}
            </Button>
          </div>
        </form>
      )}
    </Card>
  )
}

// TwoFactorGate: shown in place of every page while two-step login is
// required and this user has not set it up yet.
export const TwoFactorGate = () => {
  const { t } = useTranslation('settings')
  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <div>
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white">
          {t('twoFactor.gateTitle')}
        </h1>
        <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">{t('twoFactor.gateText')}</p>
      </div>
      <TwoFactorCard />
    </div>
  )
}
