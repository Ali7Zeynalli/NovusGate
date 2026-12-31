import { Key } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useUpdatePassword } from '@/api/client'
import { apiErrorMessage } from '@/api/errors'
import { HelpTip } from '@/components/HelpTip'

export const ChangePasswordCard: React.FC = () => {
  const { t } = useTranslation('settings')
  const [oldPassword, setOldPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const updatePassword = useUpdatePassword()

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setSuccess('')

    if (newPassword !== confirmPassword) {
      setError(t('password.mismatch'))
      return
    }

    try {
      // The server changes the password of the session's user.
      await updatePassword.mutateAsync({ oldPass: oldPassword, newPass: newPassword })
      setSuccess(t('password.success'))
      setOldPassword('')
      setNewPassword('')
      setConfirmPassword('')
    } catch (err) {
      setError(apiErrorMessage(err, t('password.failed')))
    }
  }

  return (
    <div className="bg-white dark:bg-gray-800 rounded-xl shadow-sm border border-gray-200 dark:border-gray-700 overflow-hidden">
      <div className="p-6 border-b border-gray-200 dark:border-gray-700 flex items-center gap-3">
        <div className="p-2 bg-blue-100 dark:bg-blue-900/50 rounded-lg text-blue-600 dark:text-blue-400">
          <Key className="w-5 h-5" />
        </div>
        <h2 className="text-lg font-semibold text-gray-900 dark:text-white">
          {t('password.title')}
        </h2>
      </div>

      <div className="p-6">
        <form onSubmit={handleSubmit} className="space-y-4">
          {error && (
            <div className="p-3 bg-red-50 text-red-700 dark:bg-red-900/20 dark:text-red-400 rounded-lg text-sm">
              {error}
            </div>
          )}
          {success && (
            <div className="p-3 bg-green-50 text-green-700 dark:bg-green-900/20 dark:text-green-400 rounded-lg text-sm">
              {success}
            </div>
          )}

          <div>
            <label
              htmlFor="pw-1"
              className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1"
            >
              {t('password.username')}
              <HelpTip k="helpSettings:password.username" />
            </label>
            <input
              id="pw-1"
              data-help="helpSettings:password.username"
              type="text"
              disabled
              value={localStorage.getItem('auth_username') || ''}
              className="w-full px-3 py-2 border rounded-lg bg-gray-100 dark:bg-gray-700 dark:border-gray-600 text-gray-500 dark:text-gray-400"
            />
          </div>

          <div>
            <label
              htmlFor="pw-2"
              className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1"
            >
              {t('password.current')}
              <HelpTip k="helpSettings:password.current" />
            </label>
            <input
              id="pw-2"
              data-help="helpSettings:password.current"
              type="password"
              value={oldPassword}
              onChange={(e) => setOldPassword(e.target.value)}
              className="w-full px-3 py-2 border rounded-lg focus:ring-2 focus:ring-blue-500 dark:bg-gray-700 dark:border-gray-600 dark:text-white"
              required
            />
          </div>

          <div>
            <label
              htmlFor="pw-3"
              className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1"
            >
              {t('password.new')}
              <HelpTip k="helpSettings:password.new" />
            </label>
            <input
              id="pw-3"
              data-help="helpSettings:password.new"
              type="password"
              value={newPassword}
              minLength={8}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full px-3 py-2 border rounded-lg focus:ring-2 focus:ring-blue-500 dark:bg-gray-700 dark:border-gray-600 dark:text-white"
              required
            />
          </div>

          <div>
            <label
              htmlFor="pw-4"
              className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1"
            >
              {t('password.confirm')}
              <HelpTip k="helpSettings:password.confirm" />
            </label>
            <input
              id="pw-4"
              data-help="helpSettings:password.confirm"
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="w-full px-3 py-2 border rounded-lg focus:ring-2 focus:ring-blue-500 dark:bg-gray-700 dark:border-gray-600 dark:text-white"
              required
            />
          </div>

          <button
            type="submit"
            disabled={updatePassword.isPending}
            className="w-full py-2 px-4 bg-blue-600 text-white rounded-lg hover:bg-blue-700 focus:ring-2 focus:ring-blue-500 disabled:opacity-50"
          >
            {updatePassword.isPending ? t('password.updating') : t('password.submit')}
          </button>
        </form>
      </div>
    </div>
  )
}
