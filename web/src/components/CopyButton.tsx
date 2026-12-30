import { Check, Copy } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui'
import { copyText } from '@/lib/clipboard'

// CopyButton copies a text and says so for two seconds, when it worked.
export const CopyButton = ({ text }: { text: string }) => {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  const Icon = copied ? Check : Copy
  return (
    <Button
      type="button"
      variant="secondary"
      size="sm"
      onClick={async () => {
        if (!(await copyText(text))) return
        setCopied(true)
        setTimeout(() => setCopied(false), 2000)
      }}
    >
      <Icon className="mr-1 h-4 w-4" aria-hidden="true" />
      {t(copied ? 'common:actions.copied' : 'common:actions.copy')}
    </Button>
  )
}
