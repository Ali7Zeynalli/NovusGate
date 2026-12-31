// parseSeconds reads a time as the settings form takes it: seconds ("3600"),
// units ("10m", "1h", "1d", "1d12h", "1w") or -1 for a permanent ban. null
// when it is neither. The server checks again (f2b.ParseSeconds).
const UNIT_SECONDS: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 }
export function parseSeconds(text: string): number | null {
  const s = text.trim().toLowerCase()
  if (s === '-1') return -1
  if (/^\d+$/.test(s)) return Number(s)
  if (!/^(\d+[smhdw])+$/.test(s)) return null
  let total = 0
  for (const m of s.matchAll(/(\d+)([smhdw])/g)) total += Number(m[1]) * UNIT_SECONDS[m[2]]
  return total
}

// banSequence is the length, in seconds, of the first n bans of one address:
// the same every time, or doubling up to maxtime when bans grow (Fail2Ban's
// bantime.increment). Empty for a permanent or unreadable ban time.
export function banSequence(
  bantime: number | null,
  grow: boolean,
  maxtime: number | null,
  n: number
): number[] {
  if (bantime === null || bantime <= 0) return []
  const out: number[] = []
  for (let i = 0; i < n; i++) {
    let length = grow ? bantime * 2 ** i : bantime
    if (grow && maxtime !== null && maxtime > 0 && length > maxtime) length = maxtime
    out.push(length)
  }
  return out
}

// jailSaveResult reads PUT /system/fail2ban/jail/settings: Fail2Ban may
// refuse some values, and the server then answers 206 {status:"partial",
// errors} — a 2xx, so it must not be shown as saved.
export function jailSaveResult(res: { status?: string; errors?: (string | null)[] | null }): {
  ok: boolean
  errors: string[]
} {
  if (res.status !== 'partial') return { ok: true, errors: [] }
  return { ok: false, errors: (res.errors ?? []).filter((e): e is string => !!e) }
}
