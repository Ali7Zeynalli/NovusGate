import { useCallback } from 'react'
import { useSearchParams } from 'react-router-dom'
import { tabFromParam, withTab } from '@/lib/tabs'

// useTabParam: a page's open tab, kept in the address. It replaces the
// history entry: Back leaves the page, it does not walk through the tabs.
export function useTabParam<T extends string>(
  allowed: readonly T[],
  fallback: T,
  param = 'tab'
): [T, (tab: T) => void] {
  const [searchParams, setSearchParams] = useSearchParams()
  const tab = tabFromParam(searchParams.get(param), allowed, fallback)
  const setTab = useCallback(
    (next: T) => {
      setSearchParams((current) => withTab(current.toString(), param, next, fallback), {
        replace: true,
      })
    },
    [setSearchParams, param, fallback]
  )
  return [tab, setTab]
}
