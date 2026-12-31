// Which tab of a page is open is kept in the address (?tab=devices), so a
// reload, the Back button and a shared link keep it. Pure, so
// tests/tabs.test.mjs runs it in Node; the hook is in components/useTabParam.

// tabFromParam picks the tab an address names: the value when it is one of
// the page's tabs, else the first tab (an old link, a tab the role lacks).
export function tabFromParam<T extends string>(
  value: string | null | undefined,
  allowed: readonly T[],
  fallback: T
): T {
  return value && (allowed as readonly string[]).includes(value) ? (value as T) : fallback
}

// withTab returns the query string for a tab: the first tab needs none, so
// the plain address of a page stays its first tab; other parameters stay.
export function withTab(search: string, param: string, tab: string, fallback: string): string {
  const params = new URLSearchParams(search)
  if (tab === fallback) params.delete(param)
  else params.set(param, tab)
  return params.toString()
}
