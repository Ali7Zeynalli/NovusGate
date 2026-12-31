import { Cpu, HardDrive, Network, Wrench } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api, useCan } from '@/api/client'
import { errorBodyCode } from '@/api/errors'
import { PageHeader } from '@/components/Layout'
import { Button, Input, Modal } from '@/components/ui'
import { useTabParam } from '@/components/useTabParam'
import { createPasswordGate, type Step, StepUpCancelled, withStepUp } from '@/lib/serverAdmin'
import { TabBar, type TabItem } from '@/pages/Firewall/TabBar'
import { KernelTab, NetworkTab, ServicesTab, SystemTab } from './ServerTabs'

const TABS = ['services', 'network', 'kernel', 'system'] as const
type TabId = (typeof TABS)[number]

// ServerPage: administration of the host the hub runs on (P10a, admin
// only). Reads are open to admins; changes need the password again.
export const ServerPage = () => {
  const { t } = useTranslation('server')
  const isAdmin = useCan('admin')
  const [tab, setTab] = useTabParam(TABS, 'services')
  const { ask, prompt } = useStepUpPrompt()
  const step: Step = useCallback((run) => withStepUp(run, ask), [ask])

  if (!isAdmin) {
    return (
      <div className="space-y-6">
        <PageHeader help="server.page" title={t('title')} />
        <p className="text-sm text-gray-500 dark:text-gray-400">{t('adminOnly')}</p>
      </div>
    )
  }

  const tabs: TabItem<TabId>[] = [
    { id: 'services', label: t('tabs.services'), icon: Wrench },
    { id: 'network', label: t('tabs.network'), icon: Network },
    { id: 'kernel', label: t('tabs.kernel'), icon: Cpu },
    { id: 'system', label: t('tabs.system'), icon: HardDrive },
  ]

  return (
    <div className="space-y-6">
      <PageHeader help="server.page" title={t('title')} description={t('description')} />
      <TabBar
        tabs={tabs}
        active={tab}
        onChange={setTab}
        label={t('title')}
        idPrefix="server"
        help="server.tabs"
      />
      {tab === 'services' && <ServicesTab step={step} />}
      {tab === 'network' && <NetworkTab />}
      {tab === 'kernel' && <KernelTab step={step} />}
      {tab === 'system' && <SystemTab step={step} />}
      {prompt}
    </div>
  )
}

// useStepUpPrompt: ask() opens the password prompt and settles when the
// server has accepted the password (or rejects with StepUpCancelled). Changes
// that ask while it is open wait for the same prompt.
function useStepUpPrompt() {
  const { t } = useTranslation('server')
  const [gate] = useState(createPasswordGate)
  const [open, setOpen] = useState(false)
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    gate.onChange = (isOpen) => {
      if (isOpen) {
        setPassword('')
        setError('')
      }
      setOpen(isOpen)
    }
    // Leaving the page cancels the changes still waiting for the password.
    return () => gate.rejectAll(new StepUpCancelled())
  }, [gate])

  const ask = gate.ask

  const cancel = () => gate.rejectAll(new StepUpCancelled())

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!gate.isOpen() || !password) return
    setBusy(true)
    try {
      await api.stepUp(password)
      gate.resolveAll()
    } catch (err) {
      const code = errorBodyCode(err)
      setError(
        code === 'invalid_password'
          ? t('stepUp.wrong')
          : code === 'too_many_attempts'
            ? t('stepUp.tooMany')
            : t('stepUp.failed')
      )
    } finally {
      setBusy(false)
      setPassword('')
    }
  }

  const prompt = (
    <Modal isOpen={open} onClose={cancel} title={t('stepUp.title')} size="sm">
      <form onSubmit={submit} className="space-y-4">
        <p className="text-sm text-gray-600 dark:text-gray-400">{t('stepUp.hint')}</p>
        <Input
          type="password"
          label={t('stepUp.password')}
          help="helpServer:stepUp.password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={error || undefined}
          autoComplete="current-password"
          autoFocus
        />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={cancel}>
            {t('common:actions.cancel')}
          </Button>
          <Button type="submit" loading={busy} disabled={!password}>
            {t('stepUp.confirm')}
          </Button>
        </div>
      </form>
    </Modal>
  )

  return { ask, prompt }
}
