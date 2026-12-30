// What the Docker tab of a device tells the user to run (src/lib/dockerConnect.ts).
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { dockerSetup, EXAMPLE_IMAGE, folderName, isImageName } from '../src/lib/dockerConnect.ts'

const config = `[Interface]
PrivateKey = cHJpdmF0ZQ==
Address = 100.64.20.7
DNS = 100.64.20.1, 9.9.9.9

[Peer]
PublicKey = cHVibGlj
Endpoint = vpn.example.com:51821
AllowedIPs = 100.64.0.0/10
PersistentKeepalive = 25
`
const withoutDNS = config.replace(/^DNS.*\n/m, '')

// run executes the commands in dir as the user's shell would, with a docker
// that only writes down how it was called.
function run(commands, dir) {
  const bin = join(dir, '.bin')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'docker'), `#!/bin/sh\necho "$(basename "$PWD"): $*" >> "${dir}/docker.log"\n`, { mode: 0o755 })
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` }
  try {
    execFileSync('bash', ['-c', commands], { cwd: dir, env, stdio: 'pipe' })
    return ''
  } catch (err) {
    return String(err.stderr)
  }
}

function inTemp(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'docker-tab-'))
  try {
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('a new application: two files in a folder of its own, then both start', () => {
  const s = dockerSetup(config, 'Redis cache', 'new', 'ghcr.io/company/app:1.4')
  assert.equal(s.address, '100.64.20.7')
  assert.equal(s.folder, 'vpn-redis-cache')
  assert.equal(s.compose, '')
  inTemp((dir) => {
    assert.equal(run(s.commands, dir), '')
    const at = (f) => join(dir, s.folder, f)
    assert.equal(readFileSync(at('wg_confs/wg0.conf'), 'utf8'), withoutDNS)
    assert.equal(statSync(at('wg_confs')).mode & 0o777, 0o700, 'only the owner reads the private key')
    const yml = readFileSync(at('docker-compose.yml'), 'utf8')
    assert.match(yml, /^ {2}app:.*\n {4}image: ghcr\.io\/company\/app:1\.4\n {4}network_mode: "service:vpn"$/m)
    assert.equal(yml.match(/restart: unless-stopped/g).length, 2, 'both come back after a restart of the server')
    assert.match(yml, /- \.\/wg_confs:\/config\/wg_confs:ro/)
    assert.equal(readFileSync(join(dir, 'docker.log'), 'utf8'), 'vpn-redis-cache: compose up -d\n')

    // The user changed the file; the same text pasted again must not undo that.
    writeFileSync(at('docker-compose.yml'), 'mine\n')
    assert.match(run(s.commands, dir), /File exists/)
    assert.equal(readFileSync(at('docker-compose.yml'), 'utf8'), 'mine\n')
    assert.equal(readFileSync(join(dir, 'docker.log'), 'utf8').split('\n').length, 2, 'nothing was started again')
  })
})

test('the DNS server of the VPN is asked through Docker, so that names of other containers still work', () => {
  assert.match(dockerSetup(config, 'x', 'new', EXAMPLE_IMAGE).commands, /^ {4}dns: \[100\.64\.20\.1, 9\.9\.9\.9\]$/m)
  assert.doesNotMatch(dockerSetup(config, 'x', 'new', EXAMPLE_IMAGE).commands, /^DNS/m)
  assert.doesNotMatch(dockerSetup(withoutDNS, 'x', 'new', EXAMPLE_IMAGE).commands, /dns:/)
})

test('a full tunnel is recognised: a port opened on the server then does not answer the internet', () => {
  assert.equal(dockerSetup(config, 'x', 'new', EXAMPLE_IMAGE).fullTunnel, false)
  const full = config.replace(/^AllowedIPs.*$/m, 'AllowedIPs = 0.0.0.0/0, ::/0')
  assert.equal(dockerSetup(full, 'x', 'existing', '').fullTunnel, true)
})

test('an application with its own file: the config is saved, the lines to add are shown', () => {
  const s = dockerSetup(config, 'x', 'existing', '')
  assert.match(s.compose, /^services:\n {2}vpn:\n/)
  assert.match(s.compose, /network_mode: "service:vpn"/)
  assert.doesNotMatch(s.compose, /PrivateKey|image: *$/m)
  inTemp((dir) => {
    writeFileSync(join(dir, 'docker-compose.yml'), 'mine\n')
    assert.equal(run(s.commands, dir), '')
    assert.equal(readFileSync(join(dir, 'wg_confs/wg0.conf'), 'utf8'), withoutDNS)
    assert.equal(readFileSync(join(dir, 'docker-compose.yml'), 'utf8'), 'mine\n')
    assert.equal(existsSync(join(dir, 'docker.log')), false)
  })
})

test('a new config replaces the old one, which is kept, and both containers restart', () => {
  const s = dockerSetup(config, 'x', 'renew', '')
  inTemp((dir) => {
    assert.match(run(s.commands, dir), /wg_confs\/wg0\.conf/, 'another folder: nothing happens')
    assert.equal(existsSync(join(dir, 'docker.log')), false)
    mkdirSync(join(dir, 'wg_confs'))
    writeFileSync(join(dir, 'wg_confs/wg0.conf'), 'old\n')
    assert.equal(run(s.commands, dir), '')
    assert.equal(readFileSync(join(dir, 'wg_confs/wg0.conf'), 'utf8'), withoutDNS)
    assert.equal(readFileSync(join(dir, 'wg_confs/wg0.conf.old'), 'utf8'), 'old\n')
    assert.match(readFileSync(join(dir, 'docker.log'), 'utf8'), /: compose restart\n$/)
  })
})

test('the private key does not stay in the history of the shell', () => {
  for (const use of ['new', 'existing', 'renew']) {
    inTemp((dir) => {
      const { commands } = dockerSetup(config, 'x', use, EXAMPLE_IMAGE)
      if (use === 'renew') mkdirSync(join(dir, 'wg_confs'))
      const history = join(dir, 'history')
      const input = `HISTCONTROL=ignoreboth HISTFILE=${history}\n${commands.replace(/docker compose.*$/, 'true')}\necho after\nexit\n`
      execFileSync('bash', ['--norc', '-i'], { cwd: dir, input, stdio: ['pipe', 'pipe', 'pipe'] })
      const kept = readFileSync(history, 'utf8')
      assert.match(kept, /echo after/, 'the shell keeps a history')
      assert.doesNotMatch(kept, /PrivateKey|cHJpdmF0ZQ/, use)
    })
  }
})

test('the folder name suits a shell and Compose', () => {
  assert.equal(folderName('Verilənlər bazası №1'), 'vpn-verilenler-bazasi-1')
  assert.equal(folderName('ŞƏBƏKƏ/İdarə'), 'vpn-sebeke-idare')
  assert.equal(folderName('  --  '), 'vpn-container')
  assert.equal(folderName('データ'), 'vpn-container')
  assert.equal(folderName('a; rm -rf ~'), 'vpn-a-rm-rf')
  assert.match(folderName('x'.repeat(100)), /^vpn-x{40}$/)
})

test('image names are taken as Docker takes them', () => {
  for (const ok of [EXAMPLE_IMAGE, 'redis', 'library/redis:7.2', 'ghcr.io/company/app:1.4', 'registry:5000/team/my_app-api:v1', `nginx@sha256:${'a'.repeat(64)}`]) {
    assert.ok(isImageName(ok), ok)
  }
  for (const bad of ['', 'nginx alpine', 'Nginx', 'nginx:', '/nginx', 'nginx\nEOF', '"nginx"', 'nginx:al pine', 'https://hub.docker.com/_/nginx', '-nginx']) {
    assert.equal(isImageName(bad), false, JSON.stringify(bad))
  }
  assert.equal(isImageName(`${'a-'.repeat(5000)}!`), false, 'a long wrong name is answered at once')
})
