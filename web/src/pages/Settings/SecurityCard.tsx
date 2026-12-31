import { Lock } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useMe, useSetSecuritySettings } from '@/api/client'
import { useConfirm } from '@/components/Confirm'
import { HelpTip } from '@/components/HelpTip'
import { Card } from '@/components/ui'

// SecurityCard: an admin requires two-step login of every panel user. A user
// without it then sees only its setup until it is done.
export const SecurityCard = () => {
  const { t } = useTranslation('settings')
  const ask = useConfirm()
  const { data: me } = useMe()
  const save = useSetSecuritySettings()
  const required = me?.two_factor_required ?? false
  const own = me?.two_factor_enabled ?? false

  const change = async (next: boolean) => {
    if (next && !(await ask(t('security.requireConfirm')))) return
    save.mutate({ require_two_factor: next })
  }

  return (
    <Card padding="lg" className="lg:col-span-2">
      <div className="mb-4 flex items-start gap-2">
        <Lock className="mt-0.5 h-5 w-5 text-blue-500" />
        <div>
          <h3 className="text-lg font-semibold">{t('security.title')}</h3>
          <p className="text-sm text-gray-500 dark:text-gray-400">{t('security.description')}</p>
        </div>
      </div>
      <label className="flex items-center gap-2 text-sm font-medium">
        <input
          data-help="helpSettings:security.require"
          type="checkbox"
          checked={required}
          disabled={save.isPending || (!required && !own)}
          onChange={(e) => change(e.target.checked)}
        />
        {t('security.require')}
        <HelpTip k="helpSettings:security.require" />
      </label>
      {!required && !own && (
        <p className="mt-2 text-sm text-amber-700 dark:text-amber-300">{t('security.ownFirst')}</p>
      )}
    </Card>
  )
}
