import type { Client, Source } from "./api"

export function text(data: FormData, key: string) {
  return String(data.get(key) ?? "")
}

function editedName(data: FormData, original?: string) {
  const name = text(data, "name")
  return name === original ? original : name.trim()
}

export function sourceChange(data: FormData, index?: number, source?: Source) {
  const name = editedName(data, source?.name)
  if (source) {
    return {
      action: "update", index, enabled: data.has("enabled"),
      name: name === source.name ? undefined : name,
    }
  }
  return {
    action: "add", name, url: text(data, "url").trim(), allowlist: data.get("type") === "allow",
    sha256: text(data, "sha256") || undefined,
  }
}

function lines(value: string) {
  return value.split("\n").map(line => line.trim()).filter(Boolean)
}

export function clientChange(data: FormData, index?: number, client?: Client) {
  const tags = client?.tags ?? []
  const selected = data.getAll("tags").map(String)
  const sameTags = selected.every(tag => tags.includes(tag)) && tags.every(tag => selected.includes(tag))
  const upstreams = text(data, "upstreams")
  const unchanged = client?.upstreams === null || upstreams === (client?.upstreams?.join("\n") ?? "")
  return {
    action: "save", index, name: editedName(data, client?.name),
    ids: lines(text(data, "ids")), filtering: text(data, "filtering"),
    tags: sameTags ? tags : selected,
    upstreams: unchanged ? undefined : lines(upstreams),
    upstreams_cache_enabled: data.has("cache"), upstreams_cache_size: Number(data.get("bytes")),
  }
}

export function readFields(form: HTMLFormElement, original: object, replace: boolean) {
  const changes: Record<string, boolean | string | string[] | number> = {}
  for (const [key, old] of Object.entries(original)) {
    const field = form.elements.namedItem(key)
    if (!(field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement || field instanceof HTMLSelectElement)) continue
    if (field.disabled) continue
    let value: string | number | boolean | string[] = field.value
    if (field instanceof HTMLInputElement && field.type === "checkbox") value = field.checked
    if (field instanceof HTMLInputElement && field.type === "number") value = field.valueAsNumber
    if (field instanceof HTMLTextAreaElement) {
      if (!replace && Array.isArray(old) && field.value === old.join("\n")) continue
      value = field.value ? field.value.split("\n") : []
    }
    if (replace || value !== old) changes[key] = value
  }
  return changes
}
