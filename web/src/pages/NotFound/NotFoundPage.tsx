import { Compass } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import { EmptyState } from '@/components/ui'

// NotFoundPage: an address the panel has no page for (a mistyped link, a
// page a newer or older version had). It says so and offers the way back;
// a blank page would look like the panel is broken.
export const NotFoundPage = () => {
  const { t } = useTranslation('common')
  const navigate = useNavigate()
  return (
    <EmptyState
      icon={<Compass className="mx-auto h-12 w-12" />}
      title={t('notFound.title')}
      description={t('notFound.description')}
      action={{ label: t('notFound.back'), onClick: () => navigate('/dashboard') }}
    />
  )
}
