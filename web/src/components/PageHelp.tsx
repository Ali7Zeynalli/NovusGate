import { HelpCircle } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Modal } from './ui'

// The four questions every page and every tab answers, in this order.
export const PAGE_HELP_PARTS = ['purpose', 'does', 'rules', 'how'] as const

// PageHelp: the "?" beside a page title or a tab strip. It opens a window
// that says what the page or tab is for, what it does, which rules apply
// and how to use it (helpPages:<k>.purpose / does / rules / how). The "?" on
// a field (HelpTip) explains one field; this explains the whole section.
// tests/pageHelp.test.mjs checks that every page and tab has one.
export const PageHelp = ({ k, title }: { k: string; title: string }) => {
  const { t } = useTranslation('helpPages')
  const [open, setOpen] = useState(false)
  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label={t('button', { title })}
        title={t('button', { title })}
        className="inline-flex shrink-0 items-center justify-center rounded-full p-1 text-gray-500 hover:bg-gray-100 hover:text-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-500 dark:text-gray-400 dark:hover:bg-gray-700 dark:hover:text-blue-400"
      >
        <HelpCircle className="h-5 w-5" aria-hidden="true" />
      </button>
      <Modal isOpen={open} onClose={() => setOpen(false)} title={t('title', { title })} size="lg">
        <dl className="space-y-4">
          {PAGE_HELP_PARTS.map((part) => (
            <div key={part}>
              <dt className="text-sm font-semibold text-gray-900 dark:text-white">
                {t(`parts.${part}`)}
              </dt>
              <dd className="mt-1 whitespace-pre-line text-sm text-gray-600 dark:text-gray-300">
                {t(`${k}.${part}`)}
              </dd>
            </div>
          ))}
        </dl>
      </Modal>
    </>
  )
}
