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
  401: "Check your username and password.",
  403: "This action requires a writable configuration file.",
  409: "Configuration changed or cannot be edited safely. Refresh this view before saving.",
  413: "Request too large.",
  429: "Another sign-in check is running. Try again shortly.",
  500: "Operation failed. Check filter sources, free space and server logs.",
  503: "Configuration busy. Try again shortly.",
}

let session: {authorization?: string, controller: AbortController} | undefined

export function startRouterSession() {
  session = {controller: new AbortController()}
}

export function authorize(user: string, password: string) {
  if (user.includes(":")) throw new Error("Check your username.")
  const bytes = new TextEncoder().encode(user + ":" + password)
  session = {authorization: "Basic " + btoa(String.fromCharCode(...bytes)), controller: new AbortController()}
}

export function forgetCredentials() {
  session?.controller.abort()
  session = undefined
}

export class Unauthorized extends Error {}
export const routerLogin = "Sign in to GL.iNet, then reload this page."

export async function api<T = void>(
  path: string, method = "GET", data?: object, revision?: string,
): Promise<T> {
  if (!session) throw new Unauthorized(errors[401])
  const router = session.authorization === undefined
  const headers = new Headers()
  if (session.authorization) headers.set("Authorization", session.authorization)
  else headers.set("X-Adwardo", "panel")
  if (data) headers.set("Content-Type", "application/json")
  if (revision) headers.set("If-Match", '"' + revision + '"')
  const response = await fetch((router ? "./api/v1/" : "/api/v1/") + path, {
    method, headers, body: JSON.stringify(data), credentials: router ? "same-origin" : "omit", redirect: "error", cache: "no-store",
    signal: session.controller.signal,
  })
  if (router && response.status === 401) throw new Unauthorized(routerLogin)
  if (router && response.status === 403) throw new Error("To save changes, open /control/adwardo/ on the HTTPS router panel.")
  if (response.status === 401) throw new Unauthorized(errors[401])
  if (!response.ok) throw new Error(errors[response.status] || "Server returned HTTP " + response.status)
  if (response.headers.get("Content-Type")?.includes("application/json")) return response.json()
  return undefined as T
}

export function readLog(before?: number) {
  return api<Log>("queries?limit=51" + (before ? "&before=" + before : ""))
}

export type View = "overview" | "queries" | "filters" | "resolver" | "access" | "history"

// Keep requests sequential to avoid concurrent authentication work on the router.
export async function readPage(view: View) {
  const status = await api<Status>("status")
  if (view === "overview") {
    const stats = await api<Stats>("stats")
    const report = await api<Report | {enabled: false}>("stats/history")
    const recent = await api<Log>("queries?limit=5")
    return {view, status, stats, report, recent} as const
  }
  if (view === "queries") return {view, status, log: await readLog()} as const
  const settings = await api<Settings>("settings")
  if (view === "filters") {
    const {lists} = await api<{lists: ActiveList[]}>("filters")
    return {view, status, settings, lists} as const
  }
  if (view === "access") {
    const access = await api<Access>("access")
    const profiles = await api<Profiles>("clients")
    if (profiles.revision !== settings.revision) throw new Error("Clients changed. Refresh this view.")
    if (Object.values(access).some((list: string[]) => list.some(entry => /[\r\n]/.test(entry)))) {
      throw new Error("This access list contains multiline entries and cannot be edited here.")
    }
    return {view, status, settings, access, profiles} as const
  }
  return {view, status, settings} as const
}

export type Page = Awaited<ReturnType<typeof readPage>>
