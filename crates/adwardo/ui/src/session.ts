export class Unauthorized extends Error {}

const basic = {kind: "basic"} as const
const glinet = {
  kind: "glinet",
  signIn: "Sign in to GL.iNet, then reload this page.",
  signOut: "Sign out in GL.iNet",
  loading: "Loading router settings…",
} as const

type Session = {controller: AbortController} & (
  | {kind: "basic", authorization: string}
  | {kind: "glinet"}
)

let session: Session | undefined

export function forgetCredentials() {
  session?.controller.abort()
  session = undefined
}

// The server selects the deployment. Missing credentials never imply a router login.
export function startDashboard(mount: Pick<HTMLElement, "hasAttribute">) {
  forgetCredentials()
  if (mount.hasAttribute("data-glinet")) {
    session = {kind: glinet.kind, controller: new AbortController()}
    return {
      login: glinet,
      settingsNotice: "Changes are saved in the router’s config.yaml. Restoring the original AdGuard Home backup discards these edits.",
    }
  }
  return {login: basic}
}

export function authorize(user: string, password: string) {
  forgetCredentials()
  if (user.includes(":")) throw new Error("Check your username.")
  const bytes = new TextEncoder().encode(user + ":" + password)
  const authorization = "Basic " + btoa(String.fromCharCode(...bytes))
  session = {kind: basic.kind, authorization, controller: new AbortController()}
}

const invalid = "Check your username and password."

export async function sessionFetch(path: string, method: string, headers: Headers, body?: string) {
  const current = session
  if (!current) throw new Unauthorized(invalid)
  const panel = current.kind === "glinet"
  if (panel) headers.set("X-Adwardo", "panel")
  else headers.set("Authorization", current.authorization)
  const response = await fetch((panel ? "./api/v1/" : "/api/v1/") + path, {
    method, headers, body, credentials: panel ? "same-origin" : "omit", redirect: "error", cache: "no-store",
    signal: current.controller.signal,
  })
  if (response.status === 401) throw new Unauthorized(panel ? glinet.signIn : invalid)
  if (panel && response.status === 403) throw new Error("To save changes, open /control/adwardo/ on the HTTPS router panel.")
  return response
}
