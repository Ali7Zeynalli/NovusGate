import { Box } from 'lucide-react'
import { Trans, useTranslation } from 'react-i18next'
import { CopyButton } from '@/components/CopyButton'
import { HelpTip } from '@/components/HelpTip'

// A container published on the VPN address does not start while the VPN is not
// up yet, and Docker does not try again. This lets it take the address early.
const EARLY_ADDRESS = `echo "net.ipv4.ip_nonlocal_bind = 1" | sudo tee /etc/sysctl.d/90-vpn-ports.conf
sudo sysctl --system`

interface ContainersNoteProps {
  side: 'source' | 'dest'
  hub: string // this server's address in the VPN network the rule is about
  port: string // the port the rule opens, when it is a single one
  openByDefault: boolean // the iptables engine: containers are open without a rule
}

// ContainersNote stands under a side of the rule form that means the Docker
// containers on this server: which ones they are, under which address devices
// reach them, and how to keep a port away from the internet.
export const ContainersNote = ({ side, hub, port, openByDefault }: ContainersNoteProps) => {
  const { t } = useTranslation('firewall')
  const address = `${hub || t('ruleForm.containers.serverAddress')}:${port || t('ruleForm.containers.portWord')}`
  const code = (
    <code className="px-1 rounded bg-white dark:bg-gray-800 font-mono whitespace-nowrap select-all" />
  )
  return (
    <div className="rounded-lg border border-blue-200 bg-blue-50 p-3 text-sm space-y-2 dark:border-blue-800 dark:bg-blue-900/20">
      <p className="font-medium">
        <Box className="w-4 h-4 inline mr-1" aria-hidden />
        {t('ruleForm.containers.title')}
        <HelpTip k="helpFirewall:vpnRule.containers" />
      </p>
      {side === 'dest' ? (
        <ul className="list-disc pl-5 space-y-1 text-gray-700 dark:text-gray-200">
          <li>{t('ruleForm.containers.published')}</li>
          <li>
            <Trans
              t={t}
              i18nKey="ruleForm.containers.address"
              values={{ address }}
              components={{ code }}
            />
          </li>
          <li>
            <Trans
              t={t}
              i18nKey="ruleForm.containers.vpnOnly"
              values={{ example: `${hub || '100.64.0.1'}:9300:8000` }}
              components={{ code }}
            />
            <div className="mt-1 space-y-1">
              <p>{t('ruleForm.containers.afterRestart')}</p>
              <pre className="whitespace-pre-wrap break-words rounded bg-white p-2 font-mono text-xs dark:bg-gray-800">
                {EARLY_ADDRESS}
              </pre>
              <CopyButton text={EARLY_ADDRESS} />
            </div>
          </li>
          <li>{t('ruleForm.containers.otherServer')}</li>
        </ul>
      ) : (
        <ul className="list-disc pl-5 space-y-1 text-gray-700 dark:text-gray-200">
          <li>{t('ruleForm.containers.starts')}</li>
          <li>
            <Trans
              t={t}
              i18nKey="ruleForm.containers.seenAs"
              values={{ hub: hub || t('ruleForm.containers.serverAddress') }}
              components={{ code }}
            />
          </li>
        </ul>
      )}
      {openByDefault && (
        <p className="text-amber-700 dark:text-amber-300">{t('ruleForm.containers.iptables')}</p>
      )}
    </div>
  )
}
