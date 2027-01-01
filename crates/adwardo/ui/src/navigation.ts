import type {View} from "./api"

export const views = {
  overview: ["Overview", "grid", "/"],
  queries: ["Query log", "list", "/queries"],
  filters: ["Filters", "filter", "/filters"],
  resolver: ["DNS settings", "dns", "/dns"],
  access: ["Clients", "users", "/clients"],
  history: ["History", "clock", "/history"],
} satisfies Record<View, [string, string, string]>

type Address = Pick<Location, "pathname" | "hash">

export function currentView(panel: boolean, url: Address = location): View {
  const path = panel ? url.hash.slice(1) : url.pathname
  return (Object.keys(views) as View[]).find(view => views[view][2] === path) ?? "overview"
}

// Keep the router's original entry point and relative API base intact.
export function href(view: View, panel: boolean, url: Address = location) {
  const path = views[view][2]
  return panel ? url.pathname + (path === "/" ? "" : "#" + path) : path
}
