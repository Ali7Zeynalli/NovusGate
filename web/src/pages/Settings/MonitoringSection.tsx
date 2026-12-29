import { ChevronDown } from 'lucide-react'
import type { ReactNode } from 'react'
import { Badge } from '@/components/ui'

// MonitoringSection: one monitoring module, closed until it is needed.
export const MonitoringSection = ({
  id,
  title,
  description,
  badge,
  badgeText,
  open,
  onToggle,
  children,
}: {
  id: string
  title: string
  description: string
  badge: 'default' | 'success' | 'warning' | 'danger'
  badgeText: string
  open: boolean
  onToggle: () => void
  children: ReactNode
}) => (
  <section className="rounded-lg border border-gray-200 dark:border-gray-700">
    <h4>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={onToggle}
        className="flex w-full items-center gap-3 rounded-lg px-4 py-3 text-left focus:outline-none focus:ring-2 focus:ring-blue-500"
      >
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2 text-sm font-semibold">
            {title}
            <Badge variant={badge}>{badgeText}</Badge>
          </span>
          <span className="mt-0.5 block text-sm text-gray-500 dark:text-gray-400">
            {description}
          </span>
        </span>
        <ChevronDown
          className={`h-4 w-4 shrink-0 transition-transform ${open ? 'rotate-180' : ''}`}
          aria-hidden="true"
        />
      </button>
    </h4>
    {open && (
      <div id={id} className="space-y-4 px-4 pb-4 pt-1">
        {children}
      </div>
    )}
  </section>
)

// ModuleStatus: how the module's last transfer went, in a sentence.
export const ModuleStatus = ({ bad, children }: { bad: boolean; children: ReactNode }) => (
  <p
    aria-live="polite"
    className={`break-words text-sm ${
      bad ? 'text-red-700 dark:text-red-400' : 'text-gray-600 dark:text-gray-300'
    }`}
  >
    {children}
  </p>
)
