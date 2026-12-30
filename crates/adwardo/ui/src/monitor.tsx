import { Fragment, useState } from "react"
import { readLog, type Entry, type Hour, type Log, type Page, type Report } from "./api"
import { Icon, Link, number, quantity, Table, time, useDashboard } from "./shared"

const compact = new Intl.NumberFormat(undefined, {notation: "compact", maximumFractionDigits: 1})
const duration = (us: number) => us < 1000 ? number(Math.round(us)) + " µs" : (us / 1000).toFixed(2) + " ms"
const types: Record<number, string> = {
  1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
  33: "SRV", 43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA",
}
const codes = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"]

function outcome(row: Entry) {
  if (row.blocked) return ["Blocked", "red"]
  if (row.rewritten) return ["Rewritten", "purple"]
  if (row.cached) return ["Cached", "blue"]
  if (row.rcode === 0) return ["Answered", ""]
  return ["Other", "gray"]
}

interface LogProps {
  log: Log
  recent?: boolean
  search?: string
  result?: string
}

function LogTable({log, recent, search = "", result = ""}: LogProps) {
  const filter = search.toLowerCase()
  const headers = ["Time", "Domain", "Type", "Client", "Result"]
  if (!recent) headers.push("Response", "Protocol")
  headers.push("Latency")
  const rows = []
  for (const row of log.queries.slice(0, 50)) {
    const [label, color] = outcome(row)
    if (filter && !row.name.toLowerCase().includes(filter) && !row.client.includes(filter)) continue
    if (result && label !== result) continue
    const code = codes[row.rcode] || "RCODE " + row.rcode
    const cells = [
      <span title={new Date(row.time_ms).toLocaleString()}>{time(row.time_ms)}</span>,
      row.name, types[row.type] || "TYPE" + row.type, row.client,
      <span className={"pill " + color}>{label === "Other" ? code : label}</span>,
    ]
    if (!recent) cells.push(code, row.transport.toUpperCase())
    cells.push(duration(row.elapsed_us))
    rows.push(cells)
  }
  const empty = !log.enabled ? "Logging is off. Enable it in History."
    : filter || result ? "No matches on this page." : "No queries recorded."
  return <div id={recent ? "recent" : "entries"}><Table headers={headers} rows={rows} empty={empty}/></div>
}

export function Queries({log: first}: {log: Log}) {
  const {run, clear} = useDashboard()
  const [log, setLog] = useState(first)
  const [cursors, setCursors] = useState<number[]>([])
  const [search, setSearch] = useState("")
  const [result, setResult] = useState("")

  function turnPage(next: number[]) {
    run(async () => {
      setLog(await readLog(next.at(-1)))
      setCursors(next)
    })
  }

  return <article className="card">
    <div className="row"><h2>DNS requests</h2><Link view="history">Manage history</Link></div>
    {log.enabled && <>
      <p id="counts">
        {number(log.count)} of {quantity(log.capacity, "entry", "entries")} · {number(log.evicted)} evicted · {number(log.dropped)} dropped
      </p>
      <div className="row" id="searchbar">
        <input type="search" id="search" placeholder="Find domain or client on this page" aria-label="Search this page"
          value={search} onChange={event => setSearch(event.currentTarget.value)}/>
        <select id="result" aria-label="Filter by result" value={result} onChange={event => setResult(event.currentTarget.value)}>
          <option value="">All results</option>
          <option>Blocked</option><option>Cached</option><option>Rewritten</option><option>Answered</option><option>Other</option>
        </select>
        <button className="danger" id="clear-log" onClick={() => clear("queries", "the query log")}>Clear log</button>
      </div>
    </>}
    <LogTable log={log} search={search} result={result}/>
    {log.enabled && <div className="row" id="paging">
      <button id="newer" disabled={!cursors.length} onClick={() => turnPage(cursors.slice(0, -1))}>Newer</button>
      <span id="page">Page {cursors.length + 1}</span>
      <button id="older" disabled={log.queries.length <= 50} onClick={() => turnPage([...cursors, log.queries[49].id])}>Older</button>
    </div>}
  </article>
}

function Chart({hours}: {hours: Hour[]}) {
  const peak = Math.max(0, ...hours.map(hour => hour.queries))
  if (!peak) return <div className="empty">Waiting for DNS traffic.</div>
  const step = Math.ceil(peak / 4)
  const height = (count: number) => 44 * count / step
  return <svg viewBox="0 0 654 224" role="img">
    <title>Hourly DNS traffic in local time</title>
    <desc>{hours.map(h => time(h.start_ms) + " · " + quantity(h.queries, "query", "queries") + " · " + h.blocked + " blocked").join(". ")}</desc>
    {[0, 1, 2, 3, 4].map(i => {
      const y = 190 - i * 44
      return <Fragment key={i}>
        <line x1={50} x2={628} y1={y} y2={y}/>
        <text x={46} y={y + 5} textAnchor="end">{compact.format(i * step)}</text>
      </Fragment>
    })}
    {hours.map(({start_ms, queries, blocked}, i) => {
      const x = 56 + i * 24
      return <g key={i}>
        <title>{new Date(start_ms).toLocaleString() + " · " + quantity(queries, "query", "queries") + " · " + number(blocked) + " blocked"}</title>
        <rect x={x} y={190 - height(queries)} width={15} height={height(queries)} rx={2}/>
        <rect x={x} y={190 - height(blocked)} width={15} height={height(blocked)} rx={2}/>
        {(i % 4 === 0 || i === 23) && <text x={x + 7} y={216} textAnchor="middle">{time(start_ms).slice(0, 5)}</text>}
      </g>
    })}
  </svg>
}

type Ranking = "top_domains" | "top_blocked_domains" | "top_clients"

function Analytics({report}: {report: Report}) {
  const [rank, setRank] = useState<Ranking>("top_domains")
  const {items, max_undercount} = report[rank]
  return <div id="analytics">
    <article className="card">
      <div className="row"><h2>DNS traffic</h2><span>Last 24 hours</span></div>
      <div className="legend"><span>All queries</span><span>Blocked</span></div>
      <figure id="chart" aria-label="Hourly queries and blocked requests"><Chart hours={report.hours}/></figure>
      {report.dropped > 0 && <p id="lost">{quantity(report.dropped, "sample")} dropped</p>}
    </article>
    <article className="card">
      <div className="row">
        <h2>Top 5</h2>
        <select id="rank" aria-label="Ranking" value={rank} onChange={event => setRank(event.currentTarget.value as Ranking)}>
          <option value="top_domains">Domains</option>
          <option value="top_blocked_domains">Blocked domains</option>
          <option value="top_clients">Clients</option>
        </select>
      </div>
      <div id="ranking">
        {items.slice(0, 5).map(({name, count}) => <Fragment key={name}>
          <div className="row"><span title={name}>{name}</span><b>{number(count)}</b></div>
          <progress aria-hidden="true" max={items[0].count} value={count}/>
        </Fragment>)}
        {!items.length && <div className="empty">No ranking data yet.</div>}
        {max_undercount > 0 && <p>Estimates may undercount by up to {number(max_undercount)}.</p>}
      </div>
    </article>
  </div>
}

function Count({id, value}: {id: string, value: number}) {
  return <strong id={id} title={number(value)}>{value < 10000000 ? number(value) : compact.format(value)}</strong>
}

export function Overview({page}: {page: Extract<Page, {view: "overview"}>}) {
  const {stats, report, recent, status} = page
  const rate = (value: number) => stats.queries ? (value * 100 / stats.queries).toFixed(1) + "% of queries" : "No traffic yet"
  const since = new Date(status.start_time_ms).toLocaleString([], {month: "short", day: "numeric", hour: "numeric", minute: "2-digit"})
  const {navigate} = useDashboard()
  return <>
    <div className="metrics">
      <article className="card">
        <h2><Icon name="activity"/>Total queries</h2>
        <Count id="total" value={stats.queries}/><p id="since">Since {since}</p>
      </article>
      <article className="card">
        <h2><Icon name="blocked"/>Blocked</h2>
        <Count id="denied" value={stats.blocked}/><p id="block-rate">{rate(stats.blocked)}</p>
      </article>
      <article className="card">
        <h2><Icon name="cache"/>Cache hits</h2>
        <Count id="hits" value={stats.cached}/><p id="hit-rate">{rate(stats.cached)}</p>
      </article>
      <article className="card">
        <h2><Icon name="clock"/>Avg. response</h2>
        <strong id="latency">{stats.queries ? duration(stats.elapsed_us / stats.queries) : "—"}</strong>
        <p id="failures">{quantity(stats.failed, "failed query", "failed queries")}</p>
      </article>
    </div>
    {report.enabled ? <Analytics report={report}/> : <div className="card prompt" id="no-stats">
      <div><h2>Hourly statistics are off</h2><p>Keep 24 hours of traffic counts and domain rankings in RAM.</p></div>
      <button data-view="history" onClick={() => navigate("history")}>Manage history</button>
    </div>}
    <article className="card">
      <div className="row"><h2>Recent queries</h2><Link view="queries">View log</Link></div>
      <LogTable log={recent} recent/>
    </article>
  </>
}
