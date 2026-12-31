import { useEffect, useLayoutEffect, useRef, useState } from "react"
import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query"
import { api, authorize, forgetCredentials, readPage, routerLogin, startRouterSession, Unauthorized, type Settings, type View } from "./api"
import { Dashboard, Icon, time } from "./shared"
import { Overview, Queries } from "./monitor"
import { Clients, Filters, History, Resolver } from "./settings"
import logoOnDark from "./brand/adwardo-velocity-on-dark.svg?inline"
import logoOnLight from "./brand/adwardo-velocity-on-light.svg?inline"

const views = {
  overview: ["Overview", "grid"],
  queries: ["Query log", "list"],
  filters: ["Filters", "filter"],
  resolver: ["DNS settings", "dns"],
  access: ["Clients", "users"],
  history: ["History", "clock"],
}

const client = new QueryClient({
  defaultOptions: {queries: {retry: false, networkMode: "always"}},
})
const mount = document.getElementById("root")!
const router = mount.hasAttribute("data-glinet")
const root = createRoot(mount)
if (router) startRouterSession()

function signOut() {
  forgetCredentials()
  client.clear()
  if (router) {
    root.render(<RouterNotice message={routerLogin}/>)
    return
  }
  root.unmount()
  location.reload()
}

window.addEventListener("pageshow", event => {
  if (event.persisted) signOut()
})

function Brand({onDark = false}: {onDark?: boolean}) {
  return <img className="brand" src={onDark ? logoOnDark : logoOnLight} alt="Adwardo" width="512" height="120"/>
}

function RouterNotice({message}: {message: string}) {
  return <div id="sign-in"><div><Brand/><p className="card" role="status">{message}</p></div></div>
}

interface Confirmation {
  title: string
  description: string
  action: string
  proceed: () => void
}

function ConfirmDialog({prompt, dismiss}: {prompt: Confirmation, dismiss: () => void}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useLayoutEffect(() => {
    const modal = dialog.current!
    modal.showModal()
    return () => modal.close()
  }, [prompt])

  return <dialog ref={dialog} className="card" id="confirm" aria-labelledby="confirm-title"
    aria-describedby="confirm-description" onCancel={dismiss}>
    <h2 id="confirm-title">{prompt.title}</h2>
    <p id="confirm-description">{prompt.description}</p>
    <div className="group actions">
      <button id="confirm-cancel" onClick={dismiss} autoFocus>Cancel</button>
      <button className="primary danger" id="confirm-action" onClick={() => {
        dismiss()
        prompt.proceed()
      }}>{prompt.action}</button>
    </div>
  </dialog>
}

interface LoginProps {
  busy: boolean
  error?: string
  submit: (user: string, password: string) => void
}

function Login({busy, error, submit}: LoginProps) {
  const username = useRef<HTMLInputElement>(null)
  const password = useRef<HTMLInputElement>(null)
  useEffect(() => {
    if (error) password.current?.focus()
  }, [error])
  return <div id="sign-in">
    <div>
      <Brand/>
      <form className="card" id="login" onSubmit={event => {
        event.preventDefault()
        if (busy) return
        submit(username.current!.value, password.current!.value)
        password.current!.value = ""
      }}>
        <h1>Sign in</h1>
        <p>Use your local administrator account.</p>
        <label>Username<input id="username" ref={username} autoComplete="username" required maxLength={255} autoFocus/></label>
        <label>Password<input type="password" id="password" ref={password} autoComplete="current-password" maxLength={72} required/></label>
        <button className="primary" type="submit" disabled={busy}>Sign in <Icon name="arrow"/></button>
        <p id="login-error" role="alert">{error}</p>
      </form>
      <div className="privacy"><Icon name="lock"/>Sign-in lasts until you reload or close this tab.</div>
    </div>
  </div>
}

function pageOptions(view: View) {
  return {queryKey: [view], queryFn: () => readPage(view)}
}

function App() {
  const [view, setView] = useState<View>("overview")
  // Only explicit actions may trigger bcrypt or replace a draft.
  const {data: page, dataUpdatedAt} = useQuery({...pageOptions(view), enabled: false})
  const [busy, setBusy] = useState(false)
  const [dirty, setDirty] = useState(false)
  const [prompt, setPrompt] = useState<Confirmation>()
  const [notice, setNotice] = useState<{message: string, error: boolean}>()
  const title = useRef<HTMLHeadingElement>(null)
  const message = useRef<HTMLParagraphElement>(null)

  useEffect(() => {
    if (!router) return
    run(() => show("overview"))
    // Hide a background tab until the router confirms the login is still current.
    async function checkSession() {
      mount.hidden = true
      if (document.hidden) return
      try {
        await api("status")
      } catch {
        signOut()
      } finally {
        mount.hidden = document.hidden
      }
    }
    document.addEventListener("visibilitychange", checkSession)
    return () => document.removeEventListener("visibilitychange", checkSession)
  }, [])

  useEffect(() => {
    if (!dirty) return
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      event.returnValue = true
    }
    window.addEventListener("beforeunload", warn)
    return () => window.removeEventListener("beforeunload", warn)
  }, [dirty])

  useLayoutEffect(() => {
    if (!title.current) return
    document.title = "Adwardo · " + views[view][0]
    title.current.focus({preventScroll: true})
    window.scrollTo(0, 0)
  }, [view, dataUpdatedAt])

  useEffect(() => {
    client.removeQueries({type: "inactive", predicate: query => query.queryKey[0] !== view})
  }, [view])

  useEffect(() => {
    if (notice) message.current?.scrollIntoView({block: "nearest"})
  }, [notice])

  function notify(message: string, error = false) {
    setNotice({message, error})
  }

  async function run(work: () => Promise<void>, onError?: (message: string) => void) {
    if (busy) return
    setBusy(true)
    setNotice(undefined)
    try {
      await work()
    } catch (error) {
      if (error instanceof Unauthorized && (router || page)) return signOut()
      if (!page) forgetCredentials()
      const text = error instanceof Error ? error.message : "Operation failed."
      if (onError) onError(text)
      else notify(text, true)
    } finally {
      setBusy(false)
    }
  }

  async function show(next: View) {
    await client.fetchQuery(pageOptions(next))
    setView(next)
    setDirty(false)
  }

  if (!page && router) return <RouterNotice message={notice?.message ?? "Loading router settings…"}/>
  if (!page) return <Login busy={busy} error={notice?.message} submit={(user, password) => run(async () => {
    authorize(user, password)
    await show("overview")
  })}/>

  const {protection_enabled: enabled, filtering_enabled, version} = page.status

  function afterDiscard(proceed: () => void) {
    if (!dirty) return proceed()
    setPrompt({
      title: "Discard unsaved changes?", description: "You’ll lose the edits on this page.",
      action: "Discard changes", proceed,
    })
  }

  function navigate(next: View) {
    if (!busy) afterDiscard(() => run(() => show(next)))
  }

  async function refresh(success?: string) {
    await show(view)
    if (success) notify(success)
  }

  function changeProtection() {
    run(async () => {
      const current = await api<Settings>("settings")
      if (enabled !== current.protection_enabled) throw new Error("Protection changed. Refresh this view.")
      await api("settings", "PATCH", {revision: current.revision, protection_enabled: !enabled})
      await refresh()
    })
  }

  function toggle() {
    if (busy) return
    afterDiscard(() => {
      if (!enabled) return changeProtection()
      setPrompt({
        title: "Pause protection until you resume it?",
        description: "Access restrictions and explicit rewrites stay active.",
        action: "Pause protection", proceed: changeProtection,
      })
    })
  }

  function clear(path: "queries" | "stats/history", label: string) {
    if (busy) return
    afterDiscard(() => setPrompt({
      title: "Clear " + label + " from memory?", description: "This cannot be undone.",
      action: path === "queries" ? "Clear log" : "Clear statistics",
      proceed: () => run(async () => {
        await api(path, "DELETE")
        await refresh("Cleared " + label + ".")
      }),
    }))
  }

  function nav(next: View) {
    const [label, icon] = views[next]
    return <button data-view={next} aria-current={view === next ? "page" : undefined} onClick={() => navigate(next)}>
      <Icon name={icon}/>{label}
    </button>
  }

  return <Dashboard.Provider value={{busy, dirty, setDirty, notify, run, navigate, refresh, clear}}>
    <div id="app" aria-busy={busy || undefined}>
      <aside>
        <Brand onDark/>
        <nav aria-label="Main">
          <small>Monitor</small>
          {nav("overview")}
          {nav("queries")}
          <small>Configure</small>
          {nav("filters")}
          {nav("resolver")}
          {nav("access")}
          {nav("history")}
        </nav>
        <footer>
          <div id="version">Adwardo v{version}</div>
          {router ? <div id="router-session"><Icon name="lock"/>Sign out in GL.iNet</div> :
            <button id="logout" onClick={() => afterDiscard(signOut)}><Icon name="exit-icon"/>Sign out</button>}
        </footer>
      </aside>
      <main>
        <header>
          <div className="group">
            <h1 id="title" ref={title} tabIndex={-1}>{views[view][0]}</h1>
            <span className={enabled && filtering_enabled ? "pill" : "pill red"} id="status">
              {!enabled ? "Paused" : filtering_enabled ? "Protected" : "Default filtering off"}
            </span>
          </div>
          <div className="group">
            <span id="updated">Updated {time(dataUpdatedAt)}</span>
            <button id="reload" aria-label="Refresh view" title="Refresh view" onClick={() => navigate(view)}><Icon name="refresh"/></button>
            <button id="toggle" onClick={toggle}>{enabled ? "Pause protection" : "Resume protection"}</button>
          </div>
        </header>
        {router && view !== "overview" && view !== "queries" &&
          <p className="router-note">Changes are saved in the router’s config.yaml. Restoring the original AdGuard Home backup discards these edits.</p>}
        <p id="message" ref={message} className={notice?.error ? "error" : undefined} role="status">{notice?.message}</p>
        <section id={view} key={dataUpdatedAt}>
          {page.view === "overview" && <Overview page={page}/>}
          {page.view === "queries" && <Queries log={page.log}/>}
          {page.view === "filters" && <Filters page={page}/>}
          {page.view === "resolver" && <Resolver settings={page.settings}/>}
          {page.view === "access" && <Clients page={page}/>}
          {page.view === "history" && <History settings={page.settings}/>}
        </section>
      </main>
      {prompt && <ConfirmDialog prompt={prompt} dismiss={() => setPrompt(undefined)}/>}
    </div>
  </Dashboard.Provider>
}

root.render(<QueryClientProvider client={client}><App/></QueryClientProvider>)
