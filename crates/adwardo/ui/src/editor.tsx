import { useLayoutEffect, useRef, useState } from "react"
import { api, listKey, type Client, type Source } from "./api"
import { clientChange, sourceChange } from "./changes"
import { useDashboard } from "./shared"

export type Edit =
  | {kind: "source", index?: number, item?: Source}
  | {kind: "client", index?: number, item?: Client, tags: string[]}

function SourceFields({source}: {source?: Source}) {
  return <fieldset id="source-fields">
    <label>List name<input id="source-name" name="name" required={!source} defaultValue={source?.name}
      placeholder={source ? "List " + listKey(source) : "Example blocklist"}/></label>
    {source ? <label id="source-toggle">
      <input id="source-enabled" name="enabled" type="checkbox" defaultChecked={source.enabled}/>Enable this list
    </label> : <fieldset id="subscription">
      <label>List type<select id="source-type" name="type">
        <option value="block">Blocklist</option><option value="allow">Allowlist</option>
      </select></label>
      <label>Subscription URL<input id="source-url" name="url" type="url" required placeholder="https://example.org/list.txt" spellCheck={false}/></label>
      <p>Use HTTPS. The saved URL stays hidden. Configure local files outside this dashboard.</p>
      <label>SHA-256 checksum (optional)<input id="source-pin" name="sha256" pattern="[A-Fa-f0-9]{64}" title="64 hexadecimal characters" spellCheck={false}/></label>
      <p>A checksum accepts only that exact file, including on future updates.</p>
    </fieldset>}
  </fieldset>
}

function ClientFields({client, tags}: {client?: Client, tags: string[]}) {
  const hidden = client?.upstreams === null
  return <fieldset id="client-fields">
    <label>Client name<input id="client-name" name="name" defaultValue={client?.name} placeholder="Office laptop" required/></label>
    <label>IP addresses or CIDRs, one per line<textarea required rows={3} id="client-ids" name="ids"
      defaultValue={client?.ids.join("\n")} spellCheck={false} placeholder="192.0.2.10"/></label>
    <label>Filtering<select id="client-filtering" name="filtering" defaultValue={client?.filtering ?? "inherit"}>
      <option value="inherit">Use default</option><option value="on">On</option><option value="off">Off</option>
    </select></label>
    <details id="client-tags">
      <summary>Client tags</summary>
      <div id="tag-options">{tags.map(tag => <label key={tag}>
        <input type="checkbox" name="tags" value={tag} defaultChecked={client?.tags.includes(tag)}/>{tag}
      </label>)}</div>
    </details>
    <details id="client-dns">
      <summary>DNS servers and cache</summary>
      <label>Upstream DNS, one per line<textarea rows={3} id="client-upstreams" name="upstreams" spellCheck={false}
        disabled={hidden} defaultValue={client?.upstreams?.join("\n")}
        placeholder={hidden ? "Hidden. Edit these servers in the configuration file." : "Use default servers"}/></label>
      <p>Clients without their own upstreams use the default cache.</p>
      <label><input id="client-cache" name="cache" type="checkbox" defaultChecked={client?.upstreams_cache_enabled}/>Cache responses for this client</label>
      <label>Cache size in bytes<input type="number" id="client-bytes" name="bytes" min={0} max={67108864}
        defaultValue={client?.upstreams_cache_size ?? 0} required/></label>
      <p>Zero uses 64 KiB when the client cache is on.</p>
    </details>
  </fieldset>
}

interface EditorProps {
  edit: Edit
  revision: string
  onClose: () => void
}

export function Editor({edit, revision, onClose}: EditorProps) {
  const {run, busy, setDirty, refresh, notify} = useDashboard()
  const [removing, setRemoving] = useState(false)
  const [error, setError] = useState("")
  const dialog = useRef<HTMLDialogElement>(null)
  const cancel = useRef<HTMLButtonElement>(null)
  const {kind, item, index} = edit
  const noun = kind === "client" ? "client" : "list"
  const title = kind === "client" ? "client" : !item ? "filter list" : item.allowlist ? "allowlist" : "blocklist"
  const name = item?.name || (kind === "source" && item ? "List " + listKey(item) : "")

  useLayoutEffect(() => {
    const modal = dialog.current!
    modal.showModal()
    return () => modal.close()
  }, [])

  useLayoutEffect(() => {
    if (removing) cancel.current?.focus()
  }, [removing])

  function close() {
    setDirty(false)
    onClose()
  }

  function save(data: FormData) {
    setError("")
    const change = removing ? {action: "remove", index}
      : kind === "source" ? sourceChange(data, index, item) : clientChange(data, index, item)
    let saved = false
    run(async () => {
      await api("settings", "PATCH", {revision, [kind]: change})
      saved = true
      close()
      await refresh((kind === "client" ? "Client " : "List ") + (removing ? "removed." : item ? "saved." : "added."))
    }, message => saved ? notify(message, true) : setError(message))
  }

  return <dialog ref={dialog} className="card" id="editor" aria-labelledby="editor-title" onCancel={event => {
    event.preventDefault()
    if (!busy) close()
  }}>
    <h2 id="editor-title">{removing ? "Remove " + name + "?" : (item ? "Edit " : "Add ") + title}</h2>
    <form className="edit" id="entry-form" autoComplete="off" inert={busy}
      onInput={() => setDirty(true)} onSubmit={event => {
        event.preventDefault()
        save(new FormData(event.currentTarget))
      }}>
      {removing ? <p id="editor-warning">{kind === "client"
        ? "This removes the profile. Matching devices will use the next applicable network or default settings."
        : "Removing this list discards its settings. Keep a copy of the source address if you want to add it again."}</p>
        : kind === "source" ? <SourceFields source={item}/> : <ClientFields client={item} tags={edit.tags}/>}
      <div className="group actions">
        {item && !removing && <button type="button" className="link danger" id="editor-remove" onClick={() => {
          setError("")
          setRemoving(true)
        }}>Remove {noun}</button>}
        <button type="button" id="editor-cancel" ref={cancel} onClick={close}>Cancel</button>
        <button type="submit" className={removing ? "primary danger" : "primary"} id="editor-save">
          {removing ? "Confirm removal" : (item ? "Save " : "Add ") + noun}
        </button>
      </div>
    </form>
    <output id="editor-status" className={error ? "danger" : undefined} role="status">
      {busy ? !item && kind === "source" ? "Checking subscription…" : "Saving…" : error}
    </output>
  </dialog>
}
