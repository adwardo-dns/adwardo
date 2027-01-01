export class Unauthorized extends Error {}

const native = {kind: "native", loading: "Checking sign-in…"} as const
const glinet = {
  kind: "glinet",
  signIn: "Sign in to GL.iNet, then reload this page.",
  signOut: "Sign out in GL.iNet",
  loading: "Loading router settings…",
} as const

let session: {panel: boolean, controller: AbortController} | undefined

export function forgetCredentials() {
  session?.controller.abort()
  session = undefined
}

// The server selects the deployment. Missing credentials never imply a router login.
export function startDashboard(mount: Pick<HTMLElement, "hasAttribute">) {
  forgetCredentials()
  const panel = mount.hasAttribute("data-glinet")
  session = {panel, controller: new AbortController()}
  if (panel) {
    return {
      login: glinet,
      settingsNotice: "Changes are saved in the router’s config.yaml. Restoring the original AdGuard Home backup discards these edits.",
    }
  }
  return {login: native}
}

export async function authorize(user: string, password: string) {
  if (!session || session.panel) throw new Unauthorized()
  if (user.includes(":")) throw new Error("Check your username.")
  const bytes = new TextEncoder().encode(user + ":" + password)
  const headers = new Headers({Authorization: "Basic " + btoa(String.fromCharCode(...bytes))})
  const response = await sessionFetch("session", "POST", headers)
  if (response.status !== 204) throw new Error("Could not sign in. Try again.")
}

export async function logout() {
  if (!session || session.panel) throw new Unauthorized()
  const response = await sessionFetch("session", "DELETE", new Headers())
  if (response.status !== 204) throw new Error("Could not confirm sign-out.")
}

export async function sessionFetch(path: string, method: string, headers: Headers, body?: string, signal?: AbortSignal) {
  const current = session
  if (!current) throw new Unauthorized()
  const panel = current.panel
  headers.set("X-Adwardo", panel ? "panel" : location.origin)
  const response = await fetch((panel ? "./api/v1/" : "/api/v1/") + path, {
    method, headers, body, credentials: "same-origin", redirect: "error", cache: "no-store",
    signal: signal ? AbortSignal.any([signal, current.controller.signal]) : current.controller.signal,
  })
  if (response.status === 401) {
    if (panel) throw new Unauthorized(glinet.signIn)
    throw new Unauthorized(path === "session" ? "Check your username and password." : "Sign in again.")
  }
  if (panel && response.status === 403) throw new Error("To save changes, open /control/adwardo/ on the HTTPS router panel.")
  return response
}
