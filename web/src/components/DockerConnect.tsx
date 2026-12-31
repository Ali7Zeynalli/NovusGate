import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { CopyButton } from '@/components/CopyButton'
import { Input, Select } from '@/components/ui'
import { type DockerCase, dockerSetup, EXAMPLE_IMAGE, isImageName } from '@/lib/dockerConnect'

const CASES: DockerCase[] = ['new', 'existing', 'renew']

// ToCopy is a text for the server's shell or a file, with a copy button.
const ToCopy = ({ text }: { text: string }) => (
  <div className="space-y-2">
    <pre className="max-h-64 overflow-auto whitespace-pre rounded-lg bg-gray-900 p-4 font-mono text-xs text-green-400">
      {text}
    </pre>
    <CopyButton text={text} />
  </div>
)

// DockerConnect is the Docker tab of the connect window: it puts one
// container into the VPN as this device, not the whole server.
export const DockerConnect = ({ config, device }: { config: string; device: string }) => {
  const { t } = useTranslation('nodes')
  const [use, setUse] = useState<DockerCase>('new')
  const [typed, setTyped] = useState(EXAMPLE_IMAGE)
  const image = typed.trim()
  const valid = use !== 'new' || isImageName(image)
  const { address, folder, fullTunnel, commands, compose } = dockerSetup(config, device, use, image)
  const components = {
    code: <code className="rounded bg-gray-100 px-1 font-mono dark:bg-gray-700" />,
  }
  const text = (key: string) => (
    <Trans
      t={t}
      i18nKey={`connect.docker.${key}`}
      values={{ address, folder }}
      components={components}
    />
  )
  const notes = [
    'port',
    // With a full tunnel the answers to the internet leave through the VPN and get lost.
    fullTunnel ? 'publishFull' : 'publish',
    ...(use === 'existing' ? ['names'] : []),
    'restart',
    ...(use === 'renew' ? [] : ['version']),
    'check',
    'secret',
    'hub',
  ]

  return (
    <div className="space-y-4 text-sm text-gray-700 dark:text-gray-200">
      <p>{text('intro')}</p>
      <p>{text('wholeServer')}</p>
      <Select
        label={t('connect.docker.caseLabel')}
        help="helpNodes:docker.case"
        value={use}
        onChange={(e) => setUse(e.target.value as DockerCase)}
        options={CASES.map((value) => ({ value, label: t(`connect.docker.case.${value}`) }))}
      />
      {use === 'new' && (
        <Input
          label={t('connect.docker.image')}
          help="helpNodes:docker.image"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder={EXAMPLE_IMAGE}
          spellCheck={false}
          autoCapitalize="none"
          error={valid ? undefined : t('connect.docker.imageError')}
          helperText={
            image === EXAMPLE_IMAGE
              ? t('connect.docker.imageExample', { image: EXAMPLE_IMAGE, address })
              : undefined
          }
        />
      )}
      {valid && (
        <div className="space-y-2">
          <p>{text(`run.${use}`)}</p>
          <ToCopy text={commands} />
        </div>
      )}
      {compose && (
        <div className="space-y-2">
          <p>{text('run.compose')}</p>
          <ToCopy text={compose} />
        </div>
      )}
      <div className="rounded-lg border border-blue-200 bg-blue-50 p-3 dark:border-blue-800 dark:bg-blue-900/20">
        <p className="mb-1 font-medium">{t('connect.docker.notesTitle')}</p>
        <ul className="list-disc space-y-1 pl-5">
          {notes.map((n) => (
            <li key={n}>{text(`notes.${n}`)}</li>
          ))}
        </ul>
      </div>
    </div>
  )
}
