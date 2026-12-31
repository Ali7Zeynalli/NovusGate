import { Shield, ShieldOff, Trash2, User, UserPlus } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  useCreateUser,
  useDeleteUser,
  useMe,
  useResetUserTwoFactor,
  useRoles,
  useSetUserRole,
  useUsers,
} from '@/api/client'
import { apiErrorMessage } from '@/api/errors'
import { useConfirm } from '@/components/Confirm'
import { HelpTip } from '@/components/HelpTip'
import { Badge } from '@/components/ui'
import { locale } from '@/i18n'
import { useAppStore } from '@/store'
import type { UserRole } from '@/types'

const roles: UserRole[] = ['admin', 'operator', 'viewer']

export const UserManagementCard: React.FC = () => {
  const { t } = useTranslation('settings')
  const ask = useConfirm()
  const { data: users, isLoading } = useUsers()
  const createUser = useCreateUser()
  const deleteUser = useDeleteUser()
  // An admin can turn off another user's two-step login (lost phone).
  const resetTwoFactor = useResetUserTwoFactor()
  const { data: me } = useMe()
  const setRole = useSetUserRole()
  const customRoles = (useRoles().data?.roles ?? []).filter((r) => r !== null)

  const [isAdding, setIsAdding] = useState(false)
  const [newUsername, setNewUsername] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [newRole, setNewRole] = useState<UserRole>('viewer')
  const [error, setError] = useState('')

  const handleAddUser = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      await createUser.mutateAsync({ username: newUsername, password: newPassword, role: newRole })
      setNewUsername('')
      setNewPassword('')
      setNewRole('viewer')
      setIsAdding(false)
    } catch (err) {
      setError(apiErrorMessage(err, t('users.failed')))
    }
  }

  const handleDelete = async (id: string, username: string) => {
    if (username === 'admin') {
      useAppStore
        .getState()
        .addNotification({ type: 'warning', title: t('users.cannotDeleteAdmin') }) // Simple protection
      return
    }
    if (await ask(t('users.deleteConfirm', { username }), { danger: true })) {
      await deleteUser.mutateAsync(id)
    }
  }

  return (
    <div className="bg-white dark:bg-gray-800 rounded-xl shadow-sm border border-gray-200 dark:border-gray-700 overflow-hidden">
      <div className="p-6 border-b border-gray-200 dark:border-gray-700 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-purple-100 dark:bg-purple-900/50 rounded-lg text-purple-600 dark:text-purple-400">
            <Shield className="w-5 h-5" />
          </div>
          <h2 className="text-lg font-semibold text-gray-900 dark:text-white">
            {t('users.title')}
            <HelpTip k="helpSettings:users.role" />
          </h2>
        </div>
        <button
          type="button"
          onClick={() => setIsAdding(!isAdding)}
          className="flex items-center gap-2 px-3 py-1.5 text-sm font-medium text-blue-600 hover:bg-blue-50 dark:text-blue-400 dark:hover:bg-blue-900/20 rounded-lg transition-colors"
        >
          <UserPlus className="w-4 h-4" />
          {t('users.add')}
        </button>
      </div>

      <div className="p-6">
        {isAdding && (
          <form
            onSubmit={handleAddUser}
            className="mb-6 p-4 bg-gray-50 dark:bg-gray-700/50 rounded-lg space-y-4"
          >
            <h3 className="text-sm font-medium text-gray-900 dark:text-white">
              {t('users.newDetails')}
            </h3>
            {error && <div className="text-sm text-red-600 dark:text-red-400">{error}</div>}
            <div className="grid grid-cols-2 gap-4">
              <div className="flex items-center gap-1">
                <input
                  data-help="helpSettings:users.username"
                  type="text"
                  placeholder={t('users.usernamePlaceholder')}
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  className="min-w-0 flex-1 px-3 py-2 text-sm border rounded-lg dark:bg-gray-700 dark:border-gray-600 dark:text-white"
                  required
                />
                <HelpTip k="helpSettings:users.username" />
              </div>
              <div className="flex items-center gap-1">
                <input
                  data-help="helpSettings:users.password"
                  type="password"
                  placeholder={t('users.passwordPlaceholder')}
                  value={newPassword}
                  minLength={8}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="min-w-0 flex-1 px-3 py-2 text-sm border rounded-lg dark:bg-gray-700 dark:border-gray-600 dark:text-white"
                  required
                />
                <HelpTip k="helpSettings:users.password" />
              </div>
            </div>
            <label className="block text-sm text-gray-700 dark:text-gray-300">
              {t('users.role')}
              <HelpTip k="helpSettings:users.newRole" />
              <select
                data-help="helpSettings:users.newRole"
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as UserRole)}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-lg dark:bg-gray-700 dark:border-gray-600 dark:text-white"
              >
                {roles.map((r) => (
                  <option key={r} value={r}>
                    {t(`users.roles.${r}`)}
                  </option>
                ))}
              </select>
              <span className="block mt-1 text-xs text-gray-500 dark:text-gray-400">
                {t(`users.roleHints.${newRole}`)}
              </span>
            </label>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setIsAdding(false)}
                className="px-3 py-1.5 text-sm text-gray-600 hover:text-gray-900 dark:text-gray-400 dark:hover:text-white"
              >
                {t('common:actions.cancel')}
              </button>
              <button
                type="submit"
                disabled={createUser.isPending}
                className="px-3 py-1.5 text-sm bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50"
              >
                {t('common:actions.create')}
              </button>
            </div>
          </form>
        )}

        {isLoading ? (
          <div className="text-center py-4 text-gray-500 dark:text-gray-400">
            {t('users.loading')}
          </div>
        ) : (
          <div className="space-y-2">
            {users?.map((user) => (
              <div
                key={user.id}
                className="flex items-center justify-between p-3 bg-gray-50 dark:bg-gray-700/30 rounded-lg group"
              >
                <div className="flex items-center gap-3">
                  <div className="w-8 h-8 rounded-full bg-gray-200 dark:bg-gray-600 flex items-center justify-center text-gray-500 dark:text-gray-300">
                    <User className="w-4 h-4" />
                  </div>
                  <div>
                    <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-gray-900 dark:text-white">
                      {user.username}
                      {user.two_factor_enabled && (
                        <Badge variant="success" size="sm">
                          {t('users.twoFactorOn')}
                        </Badge>
                      )}
                    </p>
                    <p className="text-xs text-gray-500 dark:text-gray-400">
                      {t('users.created', {
                        date: new Date(user.created_at).toLocaleDateString(locale()),
                      })}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <select
                    data-help="helpSettings:users.role"
                    aria-label={t('users.roleFor', { username: user.username })}
                    value={user.role === 'custom' ? `custom:${user.role_id ?? ''}` : user.role}
                    disabled={setRole.isPending}
                    onChange={(e) => {
                      const v = e.target.value
                      // Custom roles are "custom:<id>" (Settings → Roles).
                      if (v.startsWith('custom:'))
                        setRole.mutate({ id: user.id, role: 'custom', roleId: v.slice(7) })
                      else setRole.mutate({ id: user.id, role: v as UserRole })
                    }}
                    className="px-2 py-1 text-xs border rounded-lg dark:bg-gray-700 dark:border-gray-600 dark:text-white"
                  >
                    {roles.map((r) => (
                      <option key={r} value={r}>
                        {t(`users.roles.${r}`)}
                      </option>
                    ))}
                    {customRoles.length > 0 && (
                      <optgroup label={t('roles.custom')}>
                        {customRoles.map((r) => (
                          <option key={r.id} value={`custom:${r.id}`}>
                            {r.name}
                          </option>
                        ))}
                      </optgroup>
                    )}
                  </select>
                  {user.two_factor_enabled && user.id !== me?.id && (
                    <button
                      type="button"
                      onClick={async () => {
                        if (
                          await ask(t('users.resetTwoFactorConfirm', { username: user.username }), {
                            danger: true,
                          })
                        )
                          resetTwoFactor.mutate(user.id)
                      }}
                      className="p-2 text-gray-500 hover:text-amber-600 dark:text-gray-400 dark:hover:text-amber-400"
                      title={t('users.resetTwoFactor')}
                      aria-label={t('users.resetTwoFactorFor', { username: user.username })}
                    >
                      <ShieldOff className="w-4 h-4" />
                    </button>
                  )}
                  {user.username !== 'admin' && ( // Hide delete for admin
                    <button
                      type="button"
                      onClick={() => handleDelete(user.id, user.username)}
                      className="p-2 text-gray-400 hover:text-red-600 dark:hover:text-red-400 opacity-0 group-hover:opacity-100 transition-opacity"
                      title={t('users.delete')}
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  )}
                </div>
              </div>
            ))}
            {users?.length === 0 && (
              <p className="text-center text-gray-500 dark:text-gray-400 py-4">
                {t('users.empty')}
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
