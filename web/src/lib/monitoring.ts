// The monitoring modules (Settings, System, Monitoring): what Prometheus must
// be told, and how the last transfers went in one word.
import type { MonitoringSettings } from '@/types'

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

// Service is one module that sends, as the server stores it and how its last
// sendings went.
export interface Service {
  enabled: boolean
  url: string
  headersSet: boolean
  headerNames: string[]
  sentAt?: string | null
  failedAt?: string | null
  failure?: string
}

export const numbersService = (m: MonitoringSettings): Service => ({
  enabled: m.otlp_enabled,
  url: m.otlp_url,
  headersSet: m.otlp_headers_set,
  headerNames: m.otlp_header_names ?? [],
  sentAt: m.otlp_last_sent_at,
  failedAt: m.otlp_last_failed_at,
  failure: m.otlp_last_failure,
})

export const logService = (m: MonitoringSettings): Service => ({
  enabled: m.logs_enabled,
  url: m.logs_url,
  headersSet: m.logs_headers_set,
  headerNames: m.logs_header_names ?? [],
  sentAt: m.logs_last_sent_at,
  failedAt: m.logs_last_failed_at,
  failure: m.logs_last_failure,
})

export type PushState = 'off' | 'waiting' | 'sending' | 'failed'

// pushState: the server reports a failure only while it is newer than the
// last sending that worked.
export function pushState(s: Pick<Service, 'enabled' | 'sentAt' | 'failure'>): PushState {
  if (!s.enabled) return 'off'
  if (s.failure) return 'failed'
  return s.sentAt ? 'sending' : 'waiting'
}

// ServiceForm is what the page holds for such a module until it is saved.
// The headers are write-only: the server returns their names.
export interface ServiceForm {
  enabled: boolean
  url: string
  headers: string
  removeHeaders: boolean
}

export const serviceChanged = (form: ServiceForm, stored: Service): boolean =>
  form.enabled !== stored.enabled ||
  form.url.trim() !== stored.url ||
  form.headers.trim() !== '' ||
  form.removeHeaders

// newHeaders is what is sent for the headers: undefined keeps the stored
// ones, an empty text removes them.
export const newHeaders = (form: ServiceForm): string | undefined =>
  form.removeHeaders ? '' : form.headers.trim() ? form.headers : undefined
