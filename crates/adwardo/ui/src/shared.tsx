import { createContext, useContext, type ReactNode } from "react"
import type { View } from "./api"
import { href } from "./navigation"

export const number = (n: number) => n.toLocaleString()
export const quantity = (n: number, one: string, many = one + "s") => number(n) + " " + (n === 1 ? one : many)
export const time = (ms: number) => new Date(ms).toLocaleTimeString([], {hour12: false})

interface Actions {
  panel: boolean
  busy: boolean
  dirty: boolean
  setDirty: (dirty: boolean) => void
  notify: (message: string, error?: boolean) => void
  run: (work: () => Promise<void>, onError?: (message: string) => void) => void
  navigate: (next: View) => void
  refresh: (message?: string) => Promise<void>
  clear: (path: "queries" | "stats/history", label: string) => void
}

export const Dashboard = createContext<Actions | null>(null)

export function useDashboard() {
  const actions = useContext(Dashboard)
  if (!actions) throw new Error("Missing dashboard")
  return actions
}

export function Icon({name}: {name: string}) {
  return <svg aria-hidden="true"><use href={"#" + name}/></svg>
}

export function Link({view, current, children}: {view: View, current?: View, children: ReactNode}) {
  const {navigate, panel} = useDashboard()
  return <a className={current ? undefined : "link"} href={href(view, panel)} data-view={view}
    aria-current={current === view ? "page" : undefined} onClick={event => {
      if (event.button || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return
      event.preventDefault()
      navigate(view)
    }}>
    {children}{!current && <Icon name="arrow"/>}
  </a>
}

interface TableProps {
  headers: string[]
  rows: ReactNode[][]
  empty: string
}

export function Table({headers, rows, empty}: TableProps) {
  if (!rows.length) return <div className="empty">{empty}</div>
  return <div className="scroll">
    <table>
      <thead><tr>{headers.map(name => <th key={name}>{name}</th>)}</tr></thead>
      <tbody>{rows.map((values, i) => <tr key={i}>
        {values.map((value, j) => {
          const label = headers[j] === "Rules" && value === "1" ? "Rule" : headers[j]
          const wrap = ["Domain", "List", "Client", "Addresses"].includes(label)
          return <td key={label} data-label={label} className={wrap ? "wrap" : undefined}>{value}</td>
        })}
      </tr>)}</tbody>
    </table>
  </div>
}
