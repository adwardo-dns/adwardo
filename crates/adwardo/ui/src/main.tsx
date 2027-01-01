import { useEffect, useEffectEvent, useLayoutEffect, useRef, useState } from "react"
import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query"
import { api, readPage, type Settings, type View } from "./api"
import { authorize, forgetCredentials, logout, startDashboard, Unauthorized } from "./session"
import { currentView, href, views } from "./navigation"
import { Dashboard, Icon, Link, time } from "./shared"
import { Overview, Queries } from "./monitor"
import { Clients, Filters, History, Resolver } from "./settings"
import logoOnDark from "./brand/adwardo-velocity-on-dark.svg?inline"
import logoOnLight from "./brand/adwardo-velocity-on-light.svg?inline"

const client = new QueryClient({
  defaultOptions: {queries: {retry: false, networkMode: "always"}},
})
const mount = document.getElementById("root")!
const {login, settingsNotice} = startDashboard(mount)
const managed = login.kind === "glinet"
const root = createRoot(mount)
const channel = !managed && typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("adwardo-session") : null

function Brand({onDark = false}: {onDark?: boolean}) {
  return <img className="brand" src={onDark ? logoOnDark : logoOnLight} alt="Adwardo" width="512" height="120"/>
}

function SessionNotice({message, retry}: {message: string, retry?: () => void}) {
  return <div id="sign-in"><div><Brand/><div className="card" role="status">
    <p>{message}</p>
    {retry && <button className="link" onClick={retry}>Try again</button>}
  </div></div></div>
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
  useEffect(() => { document.title = "Adwardo · Sign in" }, [])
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
      <div className="privacy">{location.protocol === "https:" ? <Icon name="lock"/> : "Unencrypted HTTP."}
        {" "}Sign-in expires after 30 minutes idle or 8 hours total.</div>
    </div>
  </div>
}

function pageOptions(view: View) {
  return {queryKey: [view], queryFn: ({signal}: {signal: AbortSignal}) => readPage(view, signal)}
}

function Session() {
  // A null message mounts the dashboard, whose first status read checks the cookie.
  const [message, setMessage] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  function signedOut(reason = "") {
    forgetCredentials()
    client.clear()
    setMessage(reason)
  }

  useEffect(() => {
    const receive = () => signedOut("Signed out in another tab.")
    channel?.addEventListener("message", receive)
    return () => channel?.removeEventListener("message", receive)
  }, [])

  async function submit(user: string, password: string) {
    setBusy(true)
    setMessage("")
    startDashboard(mount)
    try {
      await authorize(user, password)
      setMessage(null)
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not sign in.")
    } finally {
      setBusy(false)
    }
  }

  if (message === null) return <App signedOut={signedOut}/>
  if (managed) return <SessionNotice message={login.signIn}/>
  return <Login busy={busy} error={message} submit={submit}/>
}

function App({signedOut}: {signedOut: (reason?: string) => void}) {
  const [view, setView] = useState(() => currentView(managed))
  // Refetch only on explicit actions. A focus change must never replace a draft.
  const {data: page, dataUpdatedAt, error, refetch} = useQuery({...pageOptions(view), staleTime: Infinity})
  const [busy, setBusy] = useState(false)
  const [dirty, setDirty] = useState(false)
  const [locked, setLocked] = useState<"checking" | "failed">()
  const [prompt, setPrompt] = useState<Confirmation>()
  const [notice, setNotice] = useState<{message: string, error: boolean}>()
  const title = useRef<HTMLHeadingElement>(null)
  const message = useRef<HTMLParagraphElement>(null)
  const entry = useRef<number>(history.state?.adwardo ?? 0)

  useEffect(() => {
    if (error instanceof Unauthorized) signedOut()
  }, [error])

  async function signOut() {
    setBusy(true)
    try {
      await logout()
      channel?.postMessage("logout")
      signedOut()
    } catch {
      signedOut("Could not confirm sign-out. This browser may still be signed in.")
    }
  }

  async function checkSession() {
    setLocked("checking")
    if (document.hidden) return
    try {
      await api("status")
      if (!document.hidden) setLocked(undefined)
    } catch (error) {
      if (error instanceof Unauthorized) signedOut()
      else setLocked("failed")
    }
  }

  useEffect(() => {
    if (!page) return
    const check = () => { void checkSession() }
    const restore = (event: PageTransitionEvent) => { if (event.persisted) check() }
    document.addEventListener("visibilitychange", check)
    window.addEventListener("pageshow", restore)
    return () => {
      document.removeEventListener("visibilitychange", check)
      window.removeEventListener("pageshow", restore)
    }
  }, [page])

  const traverse = useEffectEvent((event: PopStateEvent) => {
    // Following a manually entered panel fragment creates an unnumbered entry.
    const index = event.state?.adwardo ?? entry.current + 1
    if (event.state?.adwardo == null) history.replaceState({adwardo: index}, "")
    const delta = index - entry.current
    if (delta === 0) return
    if (busy || prompt || dirty) {
      history.go(-delta)
      if (dirty && !busy && !prompt) afterDiscard(() => {
        setDirty(false)
        history.go(delta)
      })
      return
    }
    entry.current = index
    setView(currentView(managed))
    setNotice(undefined)
  })

  useEffect(() => {
    // Number entries so cancelling Back/Forward can restore the original
    // entry without losing Forward history. Keep that number across reloads.
    history.replaceState({adwardo: entry.current}, "")
    const pop = (event: PopStateEvent) => traverse(event)
    window.addEventListener("popstate", pop)
    return () => window.removeEventListener("popstate", pop)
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
      if (error instanceof Unauthorized) return signedOut()
      const text = error instanceof Error ? error.message : "Operation failed."
      if (onError) onError(text)
      else notify(text, true)
    } finally {
      setBusy(false)
    }
  }

  if (!page) {
    if (error && !(error instanceof Unauthorized)) {
      return <SessionNotice message={error.message} retry={() => void refetch()}/>
    }
    return <SessionNotice message={login.loading}/>
  }

  const {protection_enabled: enabled, filtering_enabled, version} = page.status

  function afterDiscard(proceed: () => void) {
    if (!dirty) return proceed()
    setPrompt({
      title: "Discard unsaved changes?", description: "You’ll lose the edits on this page.",
      action: "Discard changes", proceed,
    })
  }

  function navigate(next: View) {
    if (busy || next === view) return
    afterDiscard(() => run(async () => {
      await client.fetchQuery(pageOptions(next))
      history.pushState({adwardo: entry.current + 1}, "", href(next, managed))
      entry.current++
      setView(next)
      setDirty(false)
    }))
  }

  async function refresh(success?: string) {
    await client.fetchQuery(pageOptions(view))
    setDirty(false)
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
    return <Link key={next} view={next} current={view}><Icon name={icon}/>{label}</Link>
  }

  return <Dashboard.Provider value={{panel: managed, busy, dirty, setDirty, notify, run, navigate, refresh, clear}}>
    {locked && <SessionNotice message={locked === "failed" ? "Could not check your session." : login.loading}
      retry={locked === "failed" ? () => void checkSession() : undefined}/>}
    <div id="app" hidden={!!locked} aria-busy={busy || undefined}>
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
          {managed ? <div id="router-session"><Icon name="lock"/>{login.signOut}</div> :
            <button id="logout" disabled={busy} onClick={() => afterDiscard(signOut)}><Icon name="exit-icon"/>Sign out</button>}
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
            <button id="reload" aria-label="Refresh view" title="Refresh view" onClick={() => afterDiscard(() => run(() => refresh()))}><Icon name="refresh"/></button>
            <button id="toggle" onClick={toggle}>{enabled ? "Pause protection" : "Resume protection"}</button>
          </div>
        </header>
        {settingsNotice && view !== "overview" && view !== "queries" &&
          <p className="router-note">{settingsNotice}</p>}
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

root.render(<QueryClientProvider client={client}><Session/></QueryClientProvider>)
