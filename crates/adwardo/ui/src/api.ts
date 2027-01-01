import {sessionFetch} from "./session.ts"

export interface Status {
  version: string
  start_time_ms: number
  dns_listeners: string[]
  protection_enabled: boolean
  filtering_enabled: boolean
}

interface Stats {
  queries: number
  blocked: number
  cached: number
  failed: number
  elapsed_us: number
}

export interface Hour {
  start_ms: number
  queries: number
  blocked: number
}

interface Ranking {
  items: {name: string, count: number}[]
  max_undercount: number
}

export interface Report {
  enabled: true
  hours: Hour[]
  dropped: number
  top_domains: Ranking
  top_blocked_domains: Ranking
  top_clients: Ranking
}

export interface Entry {
  id: number
  time_ms: number
  name: string
  type: number
  client: string
  rcode: number
  transport: string
  elapsed_us: number
  blocked: boolean
  cached: boolean
  rewritten: boolean
}

export type Log = {enabled: false, queries: []} | {
  enabled: true
  queries: Entry[]
  count: number
  capacity: number
  evicted: number
  dropped: number
}

interface ListKey {
  id: number
  id_text?: string
}

export function listKey(list: ListKey) {
  return list.id_text ?? list.id
}

export interface Source extends ListKey {
  name: string
  enabled: boolean
  allowlist: boolean
}

interface ActiveList extends ListKey {
  accepted: number
  invalid: number
  bytes: number
  last_updated_ms?: number | null
  last_checked_ms?: number | null
}

export interface Client {
  name: string
  ids: string[]
  tags: string[]
  filtering: "inherit" | "on" | "off"
  upstreams: string[] | null
  upstreams_cache_enabled: boolean
  upstreams_cache_size: number
}

interface Profiles {
  revision: string
  clients: Client[]
  available_tags: string[]
}

export interface Access {
  allowed_clients: string[]
  disallowed_clients: string[]
  blocked_hosts: string[]
}

export interface Settings {
  revision: string
  protection_enabled: boolean
  filtering_enabled: boolean
  refresh_on_startup: boolean
  filters_update_interval: number
  blocking_mode: string
  blocked_response_ttl: number
  history: {queries: number, max_age_seconds: number, statistics: boolean}
  user_rules: string[] | null
  upstream_dns: string[] | null
  fallback_dns: string[] | null
  bootstrap_dns: string[] | null
  enable_dnssec: boolean
  aaaa_disabled: boolean
  refuse_any: boolean
  cache_size: number
  filters: Source[]
  client_count: number
}

export interface Decision {
  decision: "none" | "allow" | "block" | "rewrite"
  protection_enabled: boolean
}

const errors: Record<number, string> = {
  400: "Invalid entry. Check addresses, rules and limits.",
  403: "This action requires a writable configuration file.",
  409: "Configuration changed or cannot be edited safely. Refresh this view before saving.",
  413: "Request too large.",
  429: "Another sign-in check is running. Try again shortly.",
  500: "Operation failed. Check filter sources, free space and server logs.",
  503: "Configuration busy. Try again shortly.",
}

export async function api<T = void>(
  path: string, method = "GET", data?: object, revision?: string, signal?: AbortSignal,
): Promise<T> {
  const headers = new Headers()
  if (data) headers.set("Content-Type", "application/json")
  if (revision) headers.set("If-Match", '"' + revision + '"')
  const response = await sessionFetch(path, method, headers, JSON.stringify(data), signal)
  if (!response.ok) throw new Error(errors[response.status] || "Server returned HTTP " + response.status)
  if (response.headers.get("Content-Type")?.includes("application/json")) return response.json()
  return undefined as T
}

export function readLog(before?: number, signal?: AbortSignal) {
  return api<Log>("queries?limit=51" + (before ? "&before=" + before : ""), "GET", undefined, undefined, signal)
}

export type View = "overview" | "queries" | "filters" | "resolver" | "access" | "history"

// Check the session before loading page data. Back/Forward can cancel the whole read.
export async function readPage(view: View, signal?: AbortSignal) {
  const read = <T>(path: string) => api<T>(path, "GET", undefined, undefined, signal)
  const status = await read<Status>("status")
  if (view === "overview") {
    const stats = await read<Stats>("stats")
    const report = await read<Report | {enabled: false}>("stats/history")
    const recent = await read<Log>("queries?limit=5")
    return {view, status, stats, report, recent} as const
  }
  if (view === "queries") return {view, status, log: await readLog(undefined, signal)} as const
  const settings = await read<Settings>("settings")
  if (view === "filters") {
    const {lists} = await read<{lists: ActiveList[]}>("filters")
    return {view, status, settings, lists} as const
  }
  if (view === "access") {
    const access = await read<Access>("access")
    const profiles = await read<Profiles>("clients")
    if (profiles.revision !== settings.revision) throw new Error("Clients changed. Refresh this view.")
    if (Object.values(access).some((list: string[]) => list.some(entry => /[\r\n]/.test(entry)))) {
      throw new Error("This access list contains multiline entries and cannot be edited here.")
    }
    return {view, status, settings, access, profiles} as const
  }
  return {view, status, settings} as const
}

export type Page = Awaited<ReturnType<typeof readPage>>
