import assert from "node:assert/strict"
import test from "node:test"
import {api, listKey, readPage} from "../src/api.ts"
import {authorize, forgetCredentials, logout, startDashboard, Unauthorized} from "../src/session.ts"
import {currentView, href, views} from "../src/navigation.ts"
import {clientChange, sourceChange} from "../src/changes.ts"

function native(t) {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "location")
  globalThis.location = new URL("http://dashboard.test:3000/filters")
  t.after(() => {
    forgetCredentials()
    if (descriptor) Object.defineProperty(globalThis, "location", descriptor)
    else delete globalThis.location
  })
  return startDashboard({hasAttribute: () => false})
}

test("all views have unique links and round-trip on both panel mounts and native URLs", () => {
  const paths = ["/", "/queries", "/filters", "/dns", "/clients", "/history"]
  assert.deepEqual(Object.keys(views).map(view => href(view, false, {})), paths)
  for (const prefix of ["", "/control/adwardo/", "/adguardhome/"]) {
    const panel = !!prefix
    for (const view of Object.keys(views)) {
      const url = new URL(href(view, panel, {pathname: prefix}), "https://panel.test")
      assert.equal(currentView(panel, url), view)
      if (panel) assert.equal(url.pathname, prefix)
      else assert.equal(url.hash, "")
      assert.equal(url.search, "")
    }
  }
  assert.equal(currentView(true, {hash: "#//other.test/"}), "overview")
  assert.equal(currentView(false, {pathname: "/", hash: "#/filters"}), "overview")
})

test("the router session stays on the same origin and never prompts for Basic credentials", async t => {
  const {login, settingsNotice} = startDashboard({hasAttribute: key => key === "data-glinet"})
  assert.equal(login.kind, "glinet")
  assert.match(settingsNotice, /config\.yaml/)
  await assert.rejects(authorize("example", "test"), Unauthorized)
  await assert.rejects(logout(), Unauthorized)
  t.after(forgetCredentials)
  let status = 200
  t.mock.method(globalThis, "fetch", async (path, request) => {
    assert.equal(path, "./api/v1/settings")
    assert.equal(request.headers.has("Authorization"), false)
    assert.equal(request.headers.get("X-Adwardo"), "panel")
    assert.equal(request.credentials, "same-origin")
    assert.equal(request.cache, "no-store")
    assert.equal(request.redirect, "error")
    return Response.json({}, {status})
  })
  await api("settings", "PATCH", {protection_enabled: true})
  status = 403
  await assert.rejects(api("settings", "PATCH", {}), /HTTPS router panel/)
  status = 401
  await assert.rejects(api("settings"), /Sign in to GL.iNet/)
})

test("only sign-in sends Basic credentials and a reload opens Filters directly", async t => {
  native(t)
  const calls = []
  let active = false
  t.mock.method(globalThis, "fetch", async (path, request) => {
    assert.equal(active, false)
    active = true
    calls.push(request.method + " " + path)
    assert.equal(request.credentials, "same-origin")
    assert.equal(request.headers.get("X-Adwardo"), location.origin)
    assert.equal(request.redirect, "error")
    assert.equal(request.cache, "no-store")
    const authorization = request.headers.get("Authorization")
    if (request.method === "POST") {
      assert.equal(Buffer.from(authorization.slice(6), "base64").toString(), "example:ü")
    } else assert.equal(authorization, null)
    await new Promise(resolve => setImmediate(resolve))
    active = false
    return path === "/api/v1/session" ? new Response(null, {status: 204}) : Response.json({})
  })
  await authorize("example", "ü")
  await readPage("overview")
  startDashboard({hasAttribute: () => false})
  await readPage(currentView(false))
  await logout()
  assert.deepEqual(calls, [
    "POST /api/v1/session", "GET /api/v1/status", "GET /api/v1/stats", "GET /api/v1/stats/history",
    "GET /api/v1/queries?limit=5", "GET /api/v1/status", "GET /api/v1/settings", "GET /api/v1/filters",
    "DELETE /api/v1/session",
  ])
})

test("a missing session stops the deep link read before any page data", async t => {
  native(t)
  const fetch = t.mock.method(globalThis, "fetch", async path => {
    assert.equal(path, "/api/v1/status")
    return new Response(null, {status: 401})
  })
  await assert.rejects(readPage("filters"), Unauthorized)
  assert.equal(fetch.mock.callCount(), 1)
})

test("aborting an old page read cancels the request and leaves the session usable", async t => {
  native(t)
  const controller = new AbortController()
  let calls = 0
  t.mock.method(globalThis, "fetch", async (path, request) => {
    if (++calls === 1) return new Promise((_, reject) => {
      request.signal.addEventListener("abort", () => reject(request.signal.reason))
    })
    return Response.json({})
  })
  const pending = readPage("filters", controller.signal)
  controller.abort()
  await assert.rejects(pending, {name: "AbortError"})
  await readPage("history")
  assert.equal(calls, 3)
})

test("access changes require the requested revision and stale reads fail", async t => {
  const responses = [{}, {revision: "a"}, {}, {revision: "b"}]
  t.mock.method(globalThis, "fetch", async (path, request) => {
    if (request.method === "PUT") {
      assert.equal(path, "/api/v1/access")
      assert.equal(request.headers.get("If-Match"), '"a"')
      assert.equal(request.headers.get("Content-Type"), "application/json")
      return new Response(null, {status: 409})
    }
    return Response.json(responses.shift())
  })
  native(t)
  await assert.rejects(readPage("access"), /Clients changed/)
  await assert.rejects(api("access", "PUT", {}, "a"), /Configuration changed/)
})

test("sign-out cancels requests and prevents further reads", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async (path, request) =>
    new Promise((resolve, reject) => {
      request.signal.addEventListener("abort", () => reject(request.signal.reason))
    }))
  native(t)
  const pending = readPage("overview")
  forgetCredentials()
  await assert.rejects(pending, {name: "AbortError"})
  await assert.rejects(readPage("overview"), Unauthorized)
  assert.equal(fetch.mock.callCount(), 1)
})

test("a rejected sign-in hides server details", async t => {
  t.mock.method(globalThis, "fetch", async () => new Response("private response", {status: 401}))
  native(t)
  await assert.rejects(authorize("a:b", "test"), /username/)
  await assert.rejects(authorize("example", "test"), /Check your username and password/)
  await assert.rejects(readPage("overview"), error => error instanceof Unauthorized && !error.message.includes("private"))
})

test("switching dashboards cancels old requests and clears the previous login", async t => {
  t.after(forgetCredentials)
  const calls = []
  t.mock.method(globalThis, "fetch", async (path, request) => {
    calls.push(request)
    return Response.json({})
  })
  native(t)
  await api("settings")
  startDashboard({hasAttribute: key => key === "data-glinet"})
  assert.equal(calls[0].signal.aborted, true)
  await api("settings")
  assert.equal(calls[1].headers.has("Authorization"), false)
  const {login, settingsNotice} = startDashboard({hasAttribute: () => false})
  assert.equal(login.kind, "native")
  assert.equal(settingsNotice, undefined)
  assert.equal(calls[1].signal.aborted, true)
  await api("settings")
  assert.equal(calls[2].headers.get("X-Adwardo"), location.origin)
  assert.equal(calls[2].credentials, "same-origin")
})

const json = value => JSON.parse(JSON.stringify(value))

test("list updates preserve hidden names and distinguish adjacent large IDs", () => {
  const source = {id: 2 ** 53, id_text: "9007199254740992", name: ""}
  const other = {...source, id_text: "9007199254740993"}
  assert.notEqual(listKey(source), listKey(other))
  const edit = new FormData()
  edit.set("name", "")
  assert.deepEqual(json(sourceChange(edit, 0, source)), {action: "update", index: 0, enabled: false})
  edit.set("name", "  New label ")
  assert.equal(sourceChange(edit, 1, other).name, "New label")
})

test("profile edits preserve names, tag order and hidden or unchanged routes", () => {
  const client = {name: " Desk ", tags: ["z", "a"], upstreams: null}
  const edit = new FormData()
  edit.set("name", client.name)
  edit.set("ids", " 192.0.2.1 \n\n192.0.2.2")
  edit.set("filtering", "inherit")
  edit.append("tags", "a")
  edit.append("tags", "z")
  edit.set("bytes", "0")
  const expected = {
    action: "save", index: 0, name: " Desk ", ids: ["192.0.2.1", "192.0.2.2"],
    filtering: "inherit", tags: ["z", "a"], upstreams_cache_enabled: false, upstreams_cache_size: 0,
  }
  assert.deepEqual(json(clientChange(edit, 0, client)), expected)
  client.upstreams = ["192.0.2.3"]
  edit.set("upstreams", "192.0.2.3")
  assert.deepEqual(json(clientChange(edit, 0, client)), expected)
  edit.set("upstreams", "")
  assert.deepEqual(json(clientChange(edit, 0, client)), {...expected, upstreams: []})
})
