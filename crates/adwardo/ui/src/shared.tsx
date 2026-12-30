import { createContext, useContext, type ReactNode } from "react"
import type { View } from "./api"

export const number = (n: number) => n.toLocaleString()
export const quantity = (n: number, one: string, many = one + "s") => number(n) + " " + (n === 1 ? one : many)
export const time = (ms: number) => new Date(ms).toLocaleTimeString([], {hour12: false})

interface Actions {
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

export function Link({view, children}: {view: View, children: ReactNode}) {
  const {navigate} = useDashboard()
  return <button className="link" data-view={view} onClick={() => navigate(view)}>
    {children} <Icon name="arrow"/>
  </button>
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
