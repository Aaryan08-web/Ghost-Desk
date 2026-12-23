import { useCallback, useEffect, useState } from 'react'
import { BrainCircuit, Check, Pencil, Plus, RefreshCw, Search, ShieldAlert, Trash2, X, XCircle } from 'lucide-react'

export type MemoryCategory =
  | 'user_preference'
  | 'personal_context'
  | 'project_context'
  | 'workflow_preference'
  | 'technical_context'

export type MemoryItem = {
  memory_id: string
  category: MemoryCategory
  memory_key: string
  content: string
  source: string
  created_at: string
  updated_at: string
}

export const MEMORY_CATEGORY_LABELS: Record<MemoryCategory, string> = {
  user_preference: 'User Preference',
  personal_context: 'Personal Context',
  project_context: 'Project Context',
  workflow_preference: 'Workflow Preference',
  technical_context: 'Technical Context',
}

const MEMORY_CATEGORIES = Object.keys(MEMORY_CATEGORY_LABELS) as MemoryCategory[]

export function formatMemoryCategory(category: string): string {
  return MEMORY_CATEGORY_LABELS[category as MemoryCategory] ?? category
}

type MemoryViewProps = {
  apiToken: string | null
  apiFetch: (path: string, token: string, init?: RequestInit) => Promise<Response>
}

export function MemoryView({ apiToken, apiFetch }: MemoryViewProps) {
  const [memories, setMemories] = useState<MemoryItem[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [categoryFilter, setCategoryFilter] = useState<MemoryCategory | ''>('')
  const [searchQuery, setSearchQuery] = useState('')
  const [feedback, setFeedback] = useState<{ ok: boolean; message: string } | null>(null)

  const [newCategory, setNewCategory] = useState<MemoryCategory>('user_preference')
  const [newKey, setNewKey] = useState('')
  const [newContent, setNewContent] = useState('')

  const [editingId, setEditingId] = useState<string | null>(null)
  const [editCategory, setEditCategory] = useState<MemoryCategory>('user_preference')
  const [editKey, setEditKey] = useState('')
  const [editContent, setEditContent] = useState('')

  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null)
  const [confirmDeleteAll, setConfirmDeleteAll] = useState(false)

  const loadMemories = useCallback(async () => {
    if (!apiToken) return
    setLoading(true)
    try {
      const params = new URLSearchParams({ limit: '200' })
      if (categoryFilter) params.set('category', categoryFilter)
      if (searchQuery.trim()) params.set('query', searchQuery.trim())
      const resp = await apiFetch(`/memory?${params.toString()}`, apiToken)
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail || `HTTP ${resp.status}`)
      }
      setMemories(body as MemoryItem[])
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not load memories: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setLoading(false)
    }
  }, [apiToken, apiFetch, categoryFilter, searchQuery])

  useEffect(() => {
    void loadMemories()
  }, [loadMemories])

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault()
    if (!apiToken || busy || !newKey.trim() || !newContent.trim()) return
    setBusy(true)
    setFeedback(null)
    try {
      const resp = await apiFetch('/memory', apiToken, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          category: newCategory,
          memory_key: newKey.trim(),
          content: newContent.trim(),
        }),
      })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail || `HTTP ${resp.status}`)
      }
      setNewKey('')
      setNewContent('')
      setFeedback({ ok: true, message: 'Memory saved locally.' })
      await loadMemories()
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not save memory: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setBusy(false)
    }
  }

  function startEdit(item: MemoryItem) {
    setEditingId(item.memory_id)
    setEditCategory(item.category)
    setEditKey(item.memory_key)
    setEditContent(item.content)
    setConfirmDeleteId(null)
    setFeedback(null)
  }

  async function handleSaveEdit(memoryId: string) {
    if (!apiToken || busy || !editKey.trim() || !editContent.trim()) return
    setBusy(true)
    setFeedback(null)
    try {
      const resp = await apiFetch(`/memory/${encodeURIComponent(memoryId)}`, apiToken, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          category: editCategory,
          memory_key: editKey.trim(),
          content: editContent.trim(),
        }),
      })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail || `HTTP ${resp.status}`)
      }
      setEditingId(null)
      setFeedback({ ok: true, message: 'Memory updated.' })
      await loadMemories()
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not update memory: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setBusy(false)
    }
  }

  async function handleDelete(memoryId: string) {
    if (!apiToken || busy) return
    setBusy(true)
    setFeedback(null)
    try {
      const resp = await apiFetch(`/memory/${encodeURIComponent(memoryId)}`, apiToken, {
        method: 'DELETE',
      })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail || `HTTP ${resp.status}`)
      }
      setConfirmDeleteId(null)
      setFeedback({ ok: true, message: 'Memory permanently deleted.' })
      await loadMemories()
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not delete memory: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setBusy(false)
    }
  }

  async function handleDeleteAll() {
    if (!apiToken || busy) return
    setBusy(true)
    setFeedback(null)
    try {
      const resp = await apiFetch('/memory', apiToken, { method: 'DELETE' })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail || `HTTP ${resp.status}`)
      }
      setConfirmDeleteAll(false)
      setFeedback({
        ok: true,
        message: `Deleted ${body?.deleted_count ?? 0} stored memor${body?.deleted_count === 1 ? 'y' : 'ies'}.`,
      })
      await loadMemories()
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not clear memories: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="settingsView" aria-label="Persistent local memory">
      <div className="settingsContent">
        <div className="settingsSection">
          <div className="diagHeader">
            <div>
              <h3>Memory (Local &amp; User-Controlled)</h3>
              <p className="settingsMuted">
                Explicitly saved local context only. GHOST does not silently record conversations, send memories to cloud providers, or grant tool permissions from memory. Never store passwords, tokens, or API keys here.
              </p>
            </div>
            <button
              type="button"
              className="settingsBtn"
              disabled={!apiToken || loading}
              onClick={() => { void loadMemories() }}
            >
              <RefreshCw size={13}/> {loading ? 'Refreshing…' : 'Refresh'}
            </button>
          </div>

          {!apiToken && (
            <div className="settingsAlert error" role="alert">
              <ShieldAlert size={14}/> <span>Connect to the GHOST Engine to manage memories.</span>
            </div>
          )}

          {feedback && (
            <div className={`settingsAlert ${feedback.ok ? 'ok' : 'error'}`} role="status">
              {feedback.ok ? <BrainCircuit size={14}/> : <XCircle size={14}/>}
              <span>{feedback.message}</span>
            </div>
          )}

          <form className="settingsCard" onSubmit={e => { void handleCreate(e) }}>
            <div className="settingsCardHead">
              <Plus size={15}/>
              <b>Add Memory</b>
            </div>
            <div className="settingsActions" style={{ flexWrap: 'wrap' }}>
              <select
                value={newCategory}
                onChange={e => setNewCategory(e.target.value as MemoryCategory)}
                aria-label="New memory category"
                disabled={!apiToken || busy}
              >
                {MEMORY_CATEGORIES.map(cat => (
                  <option key={cat} value={cat}>{MEMORY_CATEGORY_LABELS[cat]}</option>
                ))}
              </select>
              <input
                type="text"
                className="convEditInput"
                value={newKey}
                onChange={e => setNewKey(e.target.value)}
                placeholder="Short key (e.g. Preferred language)"
                maxLength={120}
                aria-label="New memory key"
                disabled={!apiToken || busy}
                style={{ flex: 1, minWidth: '200px' }}
              />
            </div>
            <textarea
              className="convEditInput"
              rows={3}
              value={newContent}
              onChange={e => setNewContent(e.target.value)}
              placeholder="Write the memory content you want GHOST to store locally…"
              maxLength={4000}
              aria-label="New memory content"
              disabled={!apiToken || busy}
              style={{ width: '100%', resize: 'vertical', marginTop: '8px' }}
            />
            <div className="settingsActions" style={{ marginTop: '8px' }}>
              <button
                type="submit"
                className="settingsBtn primary"
                disabled={!apiToken || busy || !newKey.trim() || !newContent.trim()}
              >
                <Plus size={13}/> Save Memory
              </button>
            </div>
          </form>

          <div className="settingsActions" style={{ flexWrap: 'wrap', justifyContent: 'space-between' }}>
            <div className="settingsActions" style={{ flexWrap: 'wrap', flex: 1 }}>
              <Search size={14}/>
              <input
                type="search"
                className="convEditInput"
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                placeholder="Search memories…"
                aria-label="Search memories"
                style={{ minWidth: '200px', flex: 1 }}
              />
              <select
                value={categoryFilter}
                onChange={e => setCategoryFilter(e.target.value as MemoryCategory | '')}
                aria-label="Filter memories by category"
              >
                <option value="">All categories</option>
                {MEMORY_CATEGORIES.map(cat => (
                  <option key={cat} value={cat}>{MEMORY_CATEGORY_LABELS[cat]}</option>
                ))}
              </select>
            </div>

            {memories.length > 0 && (
              <div className="settingsActions">
                {confirmDeleteAll ? (
                  <>
                    <span className="settingsMuted">Permanently delete all memories?</span>
                    <button
                      type="button"
                      className="settingsBtn danger"
                      disabled={busy}
                      onClick={() => { void handleDeleteAll() }}
                    >
                      <Trash2 size={13}/> Confirm Delete All
                    </button>
                    <button
                      type="button"
                      className="settingsBtn"
                      disabled={busy}
                      onClick={() => setConfirmDeleteAll(false)}
                    >
                      Cancel
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    className="settingsBtn danger"
                    disabled={!apiToken || busy}
                    onClick={() => setConfirmDeleteAll(true)}
                  >
                    <Trash2 size={13}/> Delete All
                  </button>
                )}
              </div>
            )}
          </div>

          {apiToken && !loading && memories.length === 0 && (
            <div className="settingsCard">
              <p className="settingsMuted">
                No memories match your filter. Add a memory above to save local context explicitly.
              </p>
            </div>
          )}

          {memories.map(item => (
            <article key={item.memory_id} className="settingsCard">
              {editingId === item.memory_id ? (
                <>
                  <div className="settingsActions" style={{ flexWrap: 'wrap' }}>
                    <select
                      value={editCategory}
                      onChange={e => setEditCategory(e.target.value as MemoryCategory)}
                      aria-label="Edit memory category"
                      disabled={busy}
                    >
                      {MEMORY_CATEGORIES.map(cat => (
                        <option key={cat} value={cat}>{MEMORY_CATEGORY_LABELS[cat]}</option>
                      ))}
                    </select>
                    <input
                      type="text"
                      className="convEditInput"
                      value={editKey}
                      onChange={e => setEditKey(e.target.value)}
                      maxLength={120}
                      aria-label="Edit memory key"
                      disabled={busy}
                      style={{ flex: 1, minWidth: '200px' }}
                    />
                  </div>
                  <textarea
                    className="convEditInput"
                    rows={3}
                    value={editContent}
                    onChange={e => setEditContent(e.target.value)}
                    maxLength={4000}
                    aria-label="Edit memory content"
                    disabled={busy}
                    style={{ width: '100%', resize: 'vertical', marginTop: '8px' }}
                  />
                  <div className="settingsActions" style={{ marginTop: '8px' }}>
                    <button
                      type="button"
                      className="settingsBtn primary"
                      disabled={busy || !editKey.trim() || !editContent.trim()}
                      onClick={() => { void handleSaveEdit(item.memory_id) }}
                    >
                      <Check size={13}/> Save
                    </button>
                    <button
                      type="button"
                      className="settingsBtn"
                      disabled={busy}
                      onClick={() => setEditingId(null)}
                    >
                      <X size={13}/> Cancel
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <div className="settingsCardHead">
                    <BrainCircuit size={15}/>
                    <b>{item.memory_key}</b>
                    <em className="diagTag">{formatMemoryCategory(item.category)}</em>
                    <span className="settingsMuted">
                      Updated {new Date(item.updated_at).toLocaleString()}
                    </span>
                  </div>
                  <p style={{ whiteSpace: 'pre-wrap', margin: '8px 0' }}>{item.content}</p>
                  <div className="settingsActions">
                    <button
                      type="button"
                      className="settingsBtn"
                      disabled={busy}
                      onClick={() => startEdit(item)}
                    >
                      <Pencil size={13}/> Edit
                    </button>
                    {confirmDeleteId === item.memory_id ? (
                      <>
                        <span className="settingsMuted">Delete permanently?</span>
                        <button
                          type="button"
                          className="settingsBtn danger"
                          disabled={busy}
                          onClick={() => { void handleDelete(item.memory_id) }}
                        >
                          <Trash2 size={13}/> Confirm Delete
                        </button>
                        <button
                          type="button"
                          className="settingsBtn"
                          disabled={busy}
                          onClick={() => setConfirmDeleteId(null)}
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="settingsBtn danger"
                        disabled={busy}
                        onClick={() => setConfirmDeleteId(item.memory_id)}
                      >
                        <Trash2 size={13}/> Delete
                      </button>
                    )}
                  </div>
                </>
              )}
            </article>
          ))}
        </div>
      </div>
    </section>
  )
}
