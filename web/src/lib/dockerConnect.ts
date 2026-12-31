// The Docker tab of a device (components/DockerConnect.tsx): what to run so
// that one container, not the whole server, is in the VPN. Pure, so
// tests/dockerConnect.test.mjs runs it in Node.
//
// The application shares the network of a WireGuard container ("vpn"), so it
// has the device's VPN address itself. Measured with Docker 26 and 29: both
// containers come back after a restart of the server.

// new: the application starts with the files made here; existing: it has a
// docker-compose.yml already; renew: only the VPN config is replaced.
export type DockerCase = 'new' | 'existing' | 'renew'

export interface DockerSetup {
  address: string // the container's VPN address
  folder: string // the folder a new application gets
  fullTunnel: boolean // all its traffic goes through the VPN
  commands: string // to paste into the server's shell
  compose: string // what an existing docker-compose.yml needs, else ''
}

export const EXAMPLE_IMAGE = 'nginx:alpine'

// [registry[:port]/]name[/name…][:tag][@digest], as Docker accepts it.
const part = '[a-z0-9]+(?:(?:__|[._]|-+)[a-z0-9]+)*'
const imageRe = new RegExp(
  `^(?:[A-Za-z0-9.-]+(?::\\d+)?/)?${part}(?:/${part})*(?::\\w[\\w.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$`
)

export function isImageName(text: string): boolean {
  return imageRe.test(text)
}

const setting = (config: string, key: string): string =>
  config.match(new RegExp(`^${key}\\s*=\\s*(.*)$`, 'm'))?.[1].trim() ?? ''

// Letters that do not fall apart into a base letter and a mark.
const plainLetters: Record<string, string> = { ə: 'e', ı: 'i', ß: 'ss', ø: 'o', ł: 'l', đ: 'd' }

// folderName is the folder for a device; Compose names the containers after
// it and takes only a-z, 0-9, "-" and "_" there.
export function folderName(device: string): string {
  const name = device
    .toLowerCase()
    .replace(/[əıßøłđ]/g, (c) => plainLetters[c])
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .replace(/[^a-z0-9]+/g, '-')
    .slice(0, 40)
    .replace(/^-+|-+$/g, '')
  return `vpn-${name || 'container'}`
}

// vpnService: the image reads every config in /config/wg_confs at each start
// (one at /config/wg0.conf is copied once and never read again). The setting
// under sysctls is what a full tunnel needs and a container cannot set itself.
const vpnService = (dns: string): string[] => [
  '  vpn:',
  '    image: linuxserver/wireguard',
  '    cap_add: [NET_ADMIN]',
  '    sysctls:',
  '      net.ipv4.conf.all.src_valid_mark: 1',
  ...(dns ? [`    dns: [${dns}]`] : []),
  '    volumes:',
  '      - ./wg_confs:/config/wg_confs:ro',
  '    restart: unless-stopped',
]

// With restart: true Compose also restarts the application when it restarts
// vpn: an application whose vpn went away has no network until then. Compose
// before 2.17 does not know it and refuses the file; the tab says so.
const inVpnNetwork = [
  '    network_mode: "service:vpn"',
  '    depends_on:',
  '      vpn:',
  '        condition: service_started',
  '        restart: true',
  '    restart: unless-stopped',
]

const file = (path: string, lines: string): string => `cat > ${path} <<'EOF'\n${lines}\nEOF`

// toPaste starts with a space: bash then keeps the text, and the private key in
// it, out of ~/.bash_history (HISTCONTROL as Ubuntu and Debian set it).
const toPaste = (...lines: string[]): string => ` ${lines.join('\n')}`

// dockerSetup returns what the tab shows. The commands never overwrite a
// folder that is there: mkdir fails and nothing after it runs.
export function dockerSetup(
  config: string,
  device: string,
  use: DockerCase,
  image: string
): DockerSetup {
  // A DNS line would take the names of the other containers (db, redis …)
  // from the application. Docker answers those itself and asks the VPN's DNS
  // server for the rest.
  const dns = setting(config, 'DNS')
  const conf = config
    .replace(/^DNS\s*=.*\r?\n?/m, '')
    .replace(/\r/g, '')
    .trim()
  const setup = {
    address: setting(config, 'Address').split('/')[0],
    folder: folderName(device),
    fullTunnel: setting(config, 'AllowedIPs')
      .split(/[\s,]+/)
      .includes('0.0.0.0/0'),
  }
  const wg = file('wg_confs/wg0.conf', conf)

  if (use === 'renew') {
    const commands = toPaste(
      'cp -p wg_confs/wg0.conf wg_confs/wg0.conf.old &&',
      wg.replace("<<'EOF'", "<<'EOF' &&"),
      'docker compose restart'
    )
    return { ...setup, commands, compose: '' }
  }
  if (use === 'existing') {
    const compose = [
      'services:',
      ...vpnService(dns),
      '    # move ports: and networks: of your application here',
      '',
      '  app: # your application, the service that is already in the file',
      ...inVpnNetwork,
    ].join('\n')
    return { ...setup, commands: toPaste('mkdir -m 700 wg_confs &&', wg), compose }
  }
  const compose = [
    'services:',
    ...vpnService(dns),
    '    # to open a port on this server too: ports: ["8080:80"]',
    '',
    '  app: # add its environment: and volumes: as usual',
    `    image: ${image}`,
    ...inVpnNetwork,
  ].join('\n')
  const commands = toPaste(
    `mkdir ${setup.folder} && cd ${setup.folder} && mkdir -m 700 wg_confs &&`,
    wg.replace("<<'EOF'", "<<'EOF' &&"),
    file('docker-compose.yml', compose).replace("<<'EOF'", "<<'EOF' &&"),
    'docker compose up -d'
  )
  return { ...setup, commands, compose: '' }
}
