import { useEffect, useRef, useState, type ReactNode } from "react"
import { api, listKey, type Access, type Decision, type Page, type Settings } from "./api"
import { readFields, text } from "./changes"
import { Editor, type Edit } from "./editor"
import { Icon, number, quantity, Table, useDashboard } from "./shared"

interface FormProps {
  settings: Settings
  children: ReactNode
  access?: Access
  history?: boolean
  id?: string
}

function SettingsForm({settings, children, access, history, id}: FormProps) {
  const {busy, setDirty, run, refresh, notify} = useDashboard()
  function submit(form: HTMLFormElement) {
    const original = access ?? (history ? settings.history : settings)
    const changes = readFields(form, original, !!access)
    if (!Object.keys(changes).length) {
      setDirty(false)
      notify("No changes to save.")
      return
    }
    run(async () => {
      if (access) {
        await api("access", "PUT", changes, settings.revision)
      } else {
        const payload = history ? {history: changes} : changes
        await api("settings", "PATCH", {revision: settings.revision, ...payload})
      }
      setDirty(false)
      await refresh("Settings saved.")
    })
  }
  return <form className="card edit" id={id} autoComplete="off" inert={busy}
    onInput={() => setDirty(true)} onSubmit={event => {
      event.preventDefault()
      submit(event.currentTarget)
    }}>{children}</form>
}

function Lines({id, label, rows, value}: {id: string, label: string, rows: number, value: string[] | null}) {
  return <label>{label}<textarea id={id} rows={rows} spellCheck={false} defaultValue={value?.join("\n")}
    disabled={value === null} placeholder={value === null ? "Hidden. Edit this field in the configuration file." : undefined}/></label>
}

function useEditor(revision: string) {
  const {busy, dirty, notify} = useDashboard()
  const [edit, setEdit] = useState<Edit>()
  function open(next: Edit) {
    if (busy) return
    if (dirty) return notify("Save or discard your pending changes first.", true)
    if (next.kind === "client" && next.item && /[\r\n]/.test(next.item.name)) {
      return notify("Multiline client names cannot be edited here.", true)
    }
    setEdit(next)
  }
  const editor = edit && <Editor edit={edit} revision={revision} onClose={() => setEdit(undefined)}/>
  return {open, editor}
}

function RuleTest() {
  const {run, busy} = useDashboard()
  const [decision, setDecision] = useState("")
  function check(data: FormData) {
    setDecision("")
    run(async () => {
      const name = text(data, "domain").trim()
      const type = text(data, "type")
      const client = text(data, "client").trim() || undefined
      const result = await api<Decision>("filters/test", "POST", {name, type, client})
      const label = {none: "No matching rule", allow: "Allow", block: "Block", rewrite: "Rewrite"}
      setDecision(name + " · " + label[result.decision] + (result.protection_enabled ? "" : " · Protection is paused"))
    })
  }
  return <form className="card" id="check" autoComplete="off" onSubmit={event => {
    event.preventDefault()
    check(new FormData(event.currentTarget))
  }}>
    <h2>Test a domain</h2>
    <p>Checks active rules for one client without sending a DNS request.</p>
    <div className="fields">
      <label>Domain<input id="domain" name="domain" required placeholder="example.org" maxLength={255}/></label>
      <label>Type<select id="type" name="type">
        {["A", "AAAA", "CNAME", "HTTPS", "MX", "TXT", "PTR", "SRV"].map(type => <option key={type}>{type}</option>)}
      </select></label>
      <label>Client IP<input id="client" name="client" placeholder="127.0.0.1" maxLength={45}/></label>
      <button type="submit" disabled={busy}>Test rules</button>
    </div>
    <output id="decision">{decision}</output>
  </form>
}

const relative = new Intl.RelativeTimeFormat("en", {style: "short"})

function listTime(ms: number | null | undefined, now: number) {
  if (ms == null) return "—"
  const date = new Date(ms)
  const exact = date.toLocaleString()
  const minutes = Math.floor((now - ms) / 60000)
  const ago = minutes < -1 ? exact : minutes < 1 ? "Just now"
    : minutes < 60 ? relative.format(-minutes, "minute")
    : minutes < 1440 ? relative.format(-Math.floor(minutes / 60), "hour")
    : relative.format(-Math.floor(minutes / 1440), "day")
  return <time dateTime={date.toISOString()} title={exact} aria-label={exact}>{ago}</time>
}

export function Filters({page}: {page: Extract<Page, {view: "filters"}>}) {
  const {settings, lists} = page
  const {busy, dirty, notify, run, refresh} = useDashboard()
  const {open, editor} = useEditor(settings.revision)
  const rules = useRef<HTMLTextAreaElement>(null)
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 60000)
    return () => clearInterval(timer)
  }, [])
  const manual = settings.filters_update_interval === 0
  const active = new Map(lists.map(list => [listKey(list), list]))
  const sources = [...settings.filters]
  if (active.has(0)) sources.push({id: 0, name: "Custom rules", enabled: true, allowlist: false})
  const rows = sources.map((source, index) => {
    const list = source.enabled && active.get(listKey(source))
    const custom = index === settings.filters.length
    const kind = custom ? "Custom" : source.allowlist ? "Allow" : "Block"
    const state = list ? <span className="pill">Active</span>
      : <span className="pill gray">{source.enabled ? "Inactive" : "Disabled"}</span>
    const label = source.name || "List " + listKey(source)
    const edit = <button className="link" aria-label={"Edit " + label} disabled={custom && settings.user_rules === null}
      onClick={() => custom ? rules.current?.focus() : open({kind: "source", index, item: source})}>Edit</button>
    return [label, kind, state, list ? number(list.accepted) : "—",
      list ? number(list.invalid) : "—", list ? number(Math.ceil(list.bytes / 1024)) + " KiB" : "—",
      list ? listTime(list.last_updated_ms, now) : "—", list ? listTime(list.last_checked_ms, now) : "—", edit]
  })

  function refreshLists() {
    if (dirty) return notify("Save or discard custom rule changes first.", true)
    run(async () => {
      await api("filters/refresh", "POST", {})
      await refresh("Filter lists refreshed.")
    })
  }

  function setStartupRefresh(enabled: boolean) {
    run(async () => {
      await api("settings", "PATCH", {revision: settings.revision, refresh_on_startup: enabled})
      await refresh("Startup preference saved.")
    })
  }

  return <>
    <article className="card">
      <div className="row">
        <h2>Filter lists</h2>
        <div className="group">
          <button id="refresh-lists" onClick={refreshLists}><Icon name="refresh"/>Refresh lists</button>
          <button className="primary" id="add-source" onClick={() => open({kind: "source"})}>Add list</button>
        </div>
      </div>
      <p>Refresh reloads local files and checks subscriptions for updates.</p>
      <label><input id="refresh_on_startup" type="checkbox" checked={!manual && settings.refresh_on_startup}
        disabled={busy || dirty || manual} onChange={event => setStartupRefresh(event.currentTarget.checked)}/>
        Check cached subscriptions on startup</label>
      {manual && <p>Automatic checks are off because the update interval is zero.</p>}
      <div id="sources"><Table headers={["List", "Type", "Status", "Rules", "Skipped", "Size", "Last updated", "Last checked", "Actions"]}
        rows={rows} empty="No lists configured."/></div>
    </article>
    <RuleTest/>
    <SettingsForm id="rules" settings={settings}>
      <h2>Custom rules</h2>
      <p>One rule per line. Use <code>||example.org^</code> to block, <code>@@||example.org^</code> to allow or <code>192.0.2.1 example.org</code> to rewrite.</p>
      <label>Rules<textarea id="user_rules" ref={rules} rows={7} spellCheck={false} defaultValue={settings.user_rules?.join("\n")}
        disabled={settings.user_rules === null} placeholder={settings.user_rules === null ? "Hidden. Edit this field in the configuration file." : undefined}/></label>
      <button className="primary" type="submit" disabled={settings.user_rules === null}>Save rules</button>
    </SettingsForm>
    {editor}
  </>
}

export function Resolver({settings}: {settings: Settings}) {
  return <SettingsForm settings={settings}>
    <h2>Upstream servers</h2>
    <p>One address per line. Use an IP address, udp://, tcp://, tls:// or https://. Hostnames require bootstrap servers.</p>
    <Lines id="upstream_dns" label="Upstream DNS" rows={3} value={settings.upstream_dns}/>
    <div className="fields">
      <Lines id="fallback_dns" label="Fallback DNS" rows={2} value={settings.fallback_dns}/>
      <Lines id="bootstrap_dns" label="Bootstrap DNS" rows={2} value={settings.bootstrap_dns}/>
    </div>
    <h2>Resolver behavior</h2>
    <label><input id="filtering_enabled" type="checkbox" defaultChecked={settings.filtering_enabled}/>Apply filter lists and custom rules</label>
    <label><input id="enable_dnssec" type="checkbox" defaultChecked={settings.enable_dnssec}/>Request DNSSEC data from upstreams</label>
    <label><input id="aaaa_disabled" type="checkbox" defaultChecked={settings.aaaa_disabled}/>Suppress AAAA answers</label>
    <label><input id="refuse_any" type="checkbox" defaultChecked={settings.refuse_any}/>Refuse ANY requests</label>
    <div className="fields">
      <label>Block response<select id="blocking_mode" defaultValue={settings.blocking_mode}>
        <option value="default">Default</option><option value="null_ip">Zero address</option>
        <option value="nxdomain">NXDOMAIN</option><option value="refused">REFUSED</option>
      </select></label>
      <label>Block TTL (seconds)<input id="blocked_response_ttl" type="number" min={0} max={4294967295}
        defaultValue={settings.blocked_response_ttl} required/></label>
      <label>Cache (bytes)<input id="cache_size" type="number" min={0} max={67108864} defaultValue={settings.cache_size} required/></label>
    </div>
    <button className="primary" type="submit">Save DNS settings</button>
  </SettingsForm>
}

export function Clients({page}: {page: Extract<Page, {view: "access"}>}) {
  const {access, settings, status, profiles: {clients, available_tags: tags}} = page
  const {open, editor} = useEditor(settings.revision)
  const policy = {inherit: "Default", on: "On", off: "Off"}
  const rows = clients.map((client, index) => {
    const edit = <button className="link" aria-label={"Edit " + client.name}
      onClick={() => open({kind: "client", index, item: client, tags})}>Edit</button>
    const mode = <span className={client.filtering === "on" ? "pill" : "pill gray"}>{policy[client.filtering]}</span>
    return [client.name, client.ids.join(", "), mode, number(client.tags.length),
      client.upstreams?.length === 0 ? "Default" : "Custom", edit]
  })
  return <>
    <article className="card">
      <div className="row">
        <h2>Client profiles</h2>
        <button className="primary" id="add-client" onClick={() => open({kind: "client", tags})}>Add client</button>
      </div>
      <p>Set filtering and DNS servers per address or network. Behind dnsmasq, devices may share the forwarder’s address.</p>
      <div id="client-list"><Table headers={["Client", "Addresses", "Filtering", "Tags", "DNS", "Actions"]}
        rows={rows} empty="No client profiles yet. All clients use the defaults."/></div>
    </article>
    <SettingsForm settings={settings} access={access}>
      <h2>Client access</h2>
      <p id="listeners">Listening on {status.dns_listeners.join(", ")} · {quantity(settings.client_count, "configured client")}</p>
      <p>Enter one IP or CIDR per line. An allowlist restricts DNS to those clients and overrides the denylist.</p>
      <div className="fields">
        <Lines id="allowed_clients" label="Allowed clients" rows={6} value={access.allowed_clients}/>
        <Lines id="disallowed_clients" label="Denied clients" rows={6} value={access.disallowed_clients}/>
      </div>
      <Lines id="blocked_hosts" label="Blocked hosts" rows={4} value={access.blocked_hosts}/>
      <p>These names remain blocked when protection is paused. Use Filters for exceptions.</p>
      <button className="primary" type="submit">Save access</button>
    </SettingsForm>
    {editor}
  </>
}

export function History({settings}: {settings: Settings}) {
  const {clear} = useDashboard()
  const {queries, max_age_seconds, statistics} = settings.history
  return <SettingsForm settings={settings} history>
    <h2>Query log</h2>
    <p>Entries include domain names and client addresses. Set the limit to zero to turn logging off. Changing either limit clears the log.</p>
    <div className="fields">
      <label>Entry limit (0–4,096)<input id="log-limit" name="queries" type="number" min={0} max={4096} defaultValue={queries} required/></label>
      <label>Maximum age (seconds)<input id="max_age_seconds" type="number" min={1} max={86400} defaultValue={max_age_seconds} required/></label>
    </div>
    <h2>Hourly statistics</h2>
    <p>Store traffic counts and domain and client rankings for 24 hours. Turning this off clears those records.</p>
    <label><input id="statistics" type="checkbox" defaultChecked={statistics}/>Collect hourly statistics</label>
    <h2>Storage</h2>
    <p>History stays in RAM and disappears on restart. The query log also has a 1 MiB name limit. Lifetime counters run until restart.</p>
    <div className="row actions">
      <button className="primary" type="submit">Save history settings</button>
      <button type="button" className="danger" id="clear-stats" disabled={!statistics}
        onClick={() => clear("stats/history", "hourly statistics")}>Clear hourly statistics</button>
    </div>
  </SettingsForm>
}
