import type React from 'react'
import { createContext, useCallback, useContext, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button, Input, Modal } from './ui'

// The panel's own "are you sure?" dialog, in place of the browser's
// confirm(): the same look and language everywhere, Escape cancels, and a
// change that cannot be undone can ask for a word (a network's name) first.
//
//   const ask = useConfirm()
//   if (await ask(t('deleteConfirm', { name }), { danger: true })) remove()

export interface ConfirmOptions {
  title?: string // default: common:confirmDialog.title
  confirmLabel?: string // default: common:actions.confirm
  danger?: boolean // red button: something is deleted or cut off
  typed?: string // the button works only after this text is typed
}

// The answer has a name of its own: the i18n scan reads an arrow type that
// ends in a generic as text between two tags.
type Answer = Promise<boolean>
type Ask = (message: string, options?: ConfirmOptions) => Answer

const ConfirmContext = createContext<Ask>(() => Promise.resolve(false))

export const useConfirm = () => useContext(ConfirmContext)

interface Pending extends ConfirmOptions {
  message: string
}

export const ConfirmProvider = ({ children }: { children: React.ReactNode }) => {
  const { t } = useTranslation('common')
  const [pending, setPending] = useState<Pending | null>(null)
  const [typed, setTyped] = useState('')
  const resolver = useRef<((ok: boolean) => void) | null>(null)

  const ask = useCallback<Ask>((message, options) => {
    // A question still open is answered "no" before the next one shows.
    resolver.current?.(false)
    setTyped('')
    setPending({ message, ...options })
    return new Promise<boolean>((resolve) => {
      resolver.current = resolve
    })
  }, [])

  const answer = (ok: boolean) => {
    resolver.current?.(ok)
    resolver.current = null
    setPending(null)
  }
  const ready = !pending?.typed || typed === pending.typed

  return (
    <ConfirmContext.Provider value={ask}>
      {children}
      <Modal
        isOpen={pending !== null}
        onClose={() => answer(false)}
        title={pending?.title ?? t('confirmDialog.title')}
        size="sm"
      >
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (ready) answer(true)
          }}
        >
          <p className="whitespace-pre-line text-sm text-gray-600 dark:text-gray-300">
            {pending?.message}
          </p>
          {pending?.typed && (
            <Input
              label={t('confirmDialog.typeToConfirm', { word: pending.typed })}
              help="helpGeneral:confirmDialog.typed"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              autoFocus
            />
          )}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={() => answer(false)}>
              {t('actions.cancel')}
            </Button>
            <Button
              type="submit"
              variant={pending?.danger ? 'danger' : 'primary'}
              disabled={!ready}
              autoFocus={!pending?.typed}
            >
              {pending?.confirmLabel ?? t('actions.confirm')}
            </Button>
          </div>
        </form>
      </Modal>
    </ConfirmContext.Provider>
  )
}
