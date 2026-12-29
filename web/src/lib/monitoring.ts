// The monitoring modules (Settings, System, Monitoring): what Prometheus must
// be told, and how the last transfers went in one word.

export const METRICS_PATH = '/api/v1/metrics'

// The API port is open to every VPN network; the panel's own port (3007)
// only to the admin network.
export const METRICS_PORT = 8080

export const TOKEN_PLACEHOLDER = '<token>'

// prometheusConfig is the part to paste into prometheus.yml. hub is the
// server's address in the network Prometheus is connected to.
export function prometheusConfig(hub: string, token: string): string {
  return [
    'scrape_configs:',
    '  - job_name: novusgate',
    '    scrape_interval: 60s',
    `    metrics_path: ${METRICS_PATH}`,
    '    authorization:',
    `      credentials: '${token || TOKEN_PLACEHOLDER}'`,
    '    static_configs:',
    `      - targets: ['${hub}:${METRICS_PORT}']`,
    '',
  ].join('\n')
}

export interface MonitoringReads {
  prometheus_enabled: boolean
  last_read_at?: string | null
  last_refused?: string
  last_failure?: string
}

export type ReadState = 'off' | 'waiting' | 'reading' | 'silent' | 'refused' | 'failed'

// Prometheus reads every minute (scrape_interval above); after five missed
// reads it has stopped.
export const SILENT_AFTER_MS = 5 * 60 * 1000

// readState: the server reports a refusal or a failure only while it is
// newer than the last good read.
export function readState(m: MonitoringReads, now: number): ReadState {
  if (!m.prometheus_enabled) return 'off'
  if (m.last_failure) return 'failed'
  if (m.last_refused) return 'refused'
  if (!m.last_read_at) return 'waiting'
  return now - Date.parse(m.last_read_at) > SILENT_AFTER_MS ? 'silent' : 'reading'
}

export interface MonitoringPushes {
  otlp_enabled: boolean
  otlp_last_sent_at?: string | null
  otlp_last_failure?: string
}

export type PushState = 'off' | 'waiting' | 'sending' | 'failed'

// pushState: the server reports a failure only while it is newer than the
// last sending that worked.
export function pushState(m: MonitoringPushes): PushState {
  if (!m.otlp_enabled) return 'off'
  if (m.otlp_last_failure) return 'failed'
  return m.otlp_last_sent_at ? 'sending' : 'waiting'
}
