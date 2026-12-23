import { useCallback, useEffect, useState } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import {
  CheckCircle2,
  FileText,
  Folder,
  FolderOpen,
  FolderPlus,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  XCircle,
} from 'lucide-react'
import {
  buildBreadcrumbs,
  diffLineKind,
  formatBytes,
  formatExclusionLabel,
  formatProposalStatusLabel,
} from './workspaceHelpers'

type WorkspaceRecord = {
  workspace_id: string
  display_name: string
  canonical_path: string
  enabled: boolean
  created_at: string
}

type DirectoryEntry = {
  name: string
  relative_path: string
  entry_type: 'file' | 'directory' | 'symlink_blocked'
  size_bytes: number | null
  modified_at: string | null
  previewable: boolean
  exclusion_reason: string | null
}

type DirectoryListing = {
  workspace_id: string
  display_name: string
  relative_path: string
  entries: DirectoryEntry[]
  truncated: boolean
  total_scanned: number
}

type FileMetadata = {
  workspace_id: string
  relative_path: string
  name: string
  entry_type: string
  size_bytes: number | null
  modified_at: string | null
  extension: string | null
  previewable: boolean
  exclusion_reason: string | null
}

type FilePreview = {
  workspace_id: string
  relative_path: string
  name: string
  size_bytes: number
  truncated: boolean
  encoding: string
  content: string
}

type ProposedDiffChange = {
  change_id?: string
  change_index?: number
  path: string
  operation: 'modify' | 'create'
  explanation: string
  base_sha256: string | null
  proposed_sha256?: string
  additions: number
  deletions: number
  unified_diff: string
  proposed_content: string
}

type ProposalRecord = {
  proposal_id: string
  workspace_id: string
  provider: 'local' | 'cloud'
  model_name: string
  objective: string
  title: string
  status: 'ready' | 'accepted' | 'rejected' | 'stale'
  stale: boolean
  stale_reasons: string[]
  plan: {
    title: string
    objective: string
    summary: string
    files_examined: string[]
    changes: ProposedDiffChange[]
    risks: string[]
    assumptions: string[]
    dependencies: string[]
    unresolved_questions: string[]
  }
  base_hashes: Record<string, string>
  created_at: string
  updated_at: string
}

type WorkspaceViewProps = {
  apiToken: string | null
  apiFetch: (path: string, token: string, init?: RequestInit) => Promise<Response>
  onOpenApprovals?: () => void
}

export function WorkspaceView({ apiToken, apiFetch, onOpenApprovals }: WorkspaceViewProps) {
  const [workspaces, setWorkspaces] = useState<WorkspaceRecord[]>([])
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [currentPath, setCurrentPath] = useState('')
  const [listing, setListing] = useState<DirectoryListing | null>(null)
  const [selectedMeta, setSelectedMeta] = useState<FileMetadata | null>(null)
  const [preview, setPreview] = useState<FilePreview | null>(null)
  const [previewError, setPreviewError] = useState<string | null>(null)
  const [loadingList, setLoadingList] = useState(false)
  const [loadingDir, setLoadingDir] = useState(false)
  const [busyAdd, setBusyAdd] = useState(false)
  const [feedback, setFeedback] = useState<{ ok: boolean; message: string } | null>(null)
  const [manualPath, setManualPath] = useState('')
  const [selectedFiles, setSelectedFiles] = useState<string[]>([])
  const [objective, setObjective] = useState('')
  const [proposalProvider, setProposalProvider] = useState<'local' | 'cloud'>('local')
  const [cloudConfirmed, setCloudConfirmed] = useState(false)
  const [generating, setGenerating] = useState(false)
  const [proposals, setProposals] = useState<ProposalRecord[]>([])
  const [proposalBusyId, setProposalBusyId] = useState<string | null>(null)
  const [changeApprovals, setChangeApprovals] = useState<Record<string, { approval_id: string; status: string }>>({})
  const [changeExecutions, setChangeExecutions] = useState<Record<string, { execution_id: string; state: string; reason_code: string | null }>>({})
  const [requestingKey, setRequestingKey] = useState<string | null>(null)
  const [confirmApplyKey, setConfirmApplyKey] = useState<string | null>(null)
  const [applyingKey, setApplyingKey] = useState<string | null>(null)

  const refreshApprovalAndExecutionState = useCallback(async () => {
    if (!apiToken) return
    try {
      const [apprResp, execResp] = await Promise.all([
        apiFetch('/approvals?limit=200', apiToken),
        apiFetch('/workspaces/executions?limit=200', apiToken),
      ])
      if (apprResp.ok) {
        const rows = (await apprResp.json()) as Array<{
          approval_id: string
          tool_name: string
          status: string
          arguments?: { proposal_id?: string; change_index?: number }
        }>
        const nextApprovals: Record<string, { approval_id: string; status: string }> = {}
        for (const row of rows) {
          if (
            row.tool_name === 'workspace.apply_proposal_change' &&
            typeof row.arguments?.proposal_id === 'string' &&
            typeof row.arguments?.change_index === 'number'
          ) {
            const key = `${row.arguments.proposal_id}:${row.arguments.change_index}`
            if (!nextApprovals[key]) {
              nextApprovals[key] = { approval_id: row.approval_id, status: row.status }
            }
          }
        }
        setChangeApprovals(nextApprovals)
      }
      if (execResp.ok) {
        const rows = (await execResp.json()) as Array<{
          execution_id: string
          proposal_id: string
          change_index: number
          state: string
          reason_code: string | null
        }>
        const nextExecs: Record<string, { execution_id: string; state: string; reason_code: string | null }> = {}
        for (const row of rows) {
          const key = `${row.proposal_id}:${row.change_index}`
          if (!nextExecs[key]) {
            nextExecs[key] = {
              execution_id: row.execution_id,
              state: row.state,
              reason_code: row.reason_code ?? null,
            }
          }
        }
        setChangeExecutions(nextExecs)
      }
    } catch {
      // Non-blocking refresh failure.
    }
  }, [apiToken, apiFetch])

  async function handleRequestChangeApproval(proposalId: string, changeIndex: number) {
    if (!apiToken || requestingKey) return
    const key = `${proposalId}:${changeIndex}`
    setRequestingKey(key)
    setFeedback(null)
    try {
      const resp = await apiFetch(
        `/workspaces/proposals/${encodeURIComponent(proposalId)}/changes/${changeIndex}/approval`,
        apiToken,
        { method: 'POST' },
      )
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setChangeApprovals(prev => ({
        ...prev,
        [key]: { approval_id: String(body.approval_id), status: String(body.status) },
      }))
      setFeedback({
        ok: true,
        message: 'Exact-action approval requested. Approving it does not apply changes automatically.',
      })
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not request approval: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setRequestingKey(null)
    }
  }

  async function handleApplyApprovedChange(proposalId: string, changeIndex: number, approvalId: string) {
    if (!apiToken || applyingKey) return
    const key = `${proposalId}:${changeIndex}`
    setApplyingKey(key)
    setConfirmApplyKey(null)
    setFeedback(null)
    try {
      const resp = await apiFetch(
        `/workspaces/proposals/${encodeURIComponent(proposalId)}/changes/${changeIndex}/apply`,
        apiToken,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ approval_id: approvalId }),
        },
      )
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setChangeExecutions(prev => ({
        ...prev,
        [key]: {
          execution_id: String(body.execution_id),
          state: String(body.state),
          reason_code: body.reason_code ? String(body.reason_code) : null,
        },
      }))
      setFeedback({
        ok: body.state === 'applied',
        message:
          body.state === 'applied'
            ? `Change applied safely (execution ${String(body.execution_id).slice(0, 10)}…).`
            : `Execution ended with state: ${String(body.state)}.`,
      })
      await refreshApprovalAndExecutionState()
      if (selectedId) {
        await loadProposals(selectedId)
      }
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not apply change: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
      await refreshApprovalAndExecutionState()
    } finally {
      setApplyingKey(null)
    }
  }

  const loadProposals = useCallback(async (wsId: string) => {
    if (!apiToken) return
    try {
      const resp = await apiFetch(`/workspaces/proposals?workspace_id=${encodeURIComponent(wsId)}`, apiToken)
      if (!resp.ok) return
      const data = (await resp.json()) as ProposalRecord[]
      setProposals(data)
    } catch {
      // Non-blocking refresh failure.
    }
  }, [apiToken, apiFetch])

  useEffect(() => {
    if (selectedId && apiToken) {
      void loadProposals(selectedId)
      void refreshApprovalAndExecutionState()
    } else {
      setProposals([])
      setSelectedFiles([])
      setChangeApprovals({})
      setChangeExecutions({})
    }
  }, [selectedId, apiToken, loadProposals, refreshApprovalAndExecutionState])

  function toggleFileSelection(relPath: string) {
    setSelectedFiles(prev =>
      prev.includes(relPath) ? prev.filter(p => p !== relPath) : [...prev, relPath],
    )
  }

  async function handleGenerateProposal() {
    if (!apiToken || !selectedId || generating) return
    if (selectedFiles.length === 0 || !objective.trim()) return
    setGenerating(true)
    setFeedback(null)
    try {
      const resp = await apiFetch(`/workspaces/${encodeURIComponent(selectedId)}/proposals`, apiToken, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          objective: objective.trim(),
          files: selectedFiles,
          provider: proposalProvider,
          cloud_confirmed: proposalProvider === 'cloud' ? cloudConfirmed : false,
        }),
      })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setFeedback({ ok: true, message: 'Proposal generated for review. No workspace files were modified.' })
      setObjective('')
      setCloudConfirmed(false)
      await loadProposals(selectedId)
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not generate proposal: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setGenerating(false)
    }
  }

  async function handleProposalAction(proposalId: string, action: 'accept' | 'reject' | 'discard') {
    if (!apiToken || !selectedId || proposalBusyId) return
    setProposalBusyId(proposalId)
    setFeedback(null)
    try {
      const path =
        action === 'discard'
          ? `/workspaces/proposals/${encodeURIComponent(proposalId)}`
          : `/workspaces/proposals/${encodeURIComponent(proposalId)}/${action}`
      const method = action === 'discard' ? 'DELETE' : 'POST'
      const resp = await apiFetch(path, apiToken, { method })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setFeedback({
        ok: true,
        message:
          action === 'accept'
            ? 'Plan accepted as a review decision only. No files were modified.'
            : action === 'reject'
              ? 'Proposal rejected.'
              : 'Proposal discarded.',
      })
      await loadProposals(selectedId)
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not ${action} proposal: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setProposalBusyId(null)
    }
  }

  const selectedWorkspace = workspaces.find(w => w.workspace_id === selectedId) ?? null

  const loadWorkspaces = useCallback(async () => {
    if (!apiToken) return
    setLoadingList(true)
    try {
      const resp = await apiFetch('/workspaces', apiToken)
      if (!resp.ok) {
        const body = await resp.json().catch(() => null)
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      const data = (await resp.json()) as WorkspaceRecord[]
      setWorkspaces(data)
      if (selectedId && !data.some(w => w.workspace_id === selectedId)) {
        setSelectedId(null)
        setListing(null)
        setSelectedMeta(null)
        setPreview(null)
      }
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not load workspaces: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setLoadingList(false)
    }
  }, [apiToken, apiFetch, selectedId])

  useEffect(() => {
    void loadWorkspaces()
  }, [loadWorkspaces])

  const loadDirectory = useCallback(async (wsId: string, relPath: string) => {
    if (!apiToken) return
    setLoadingDir(true)
    setPreview(null)
    setPreviewError(null)
    setSelectedMeta(null)
    try {
      const qs = relPath ? `?path=${encodeURIComponent(relPath)}` : ''
      const resp = await apiFetch(`/workspaces/${encodeURIComponent(wsId)}/list${qs}`, apiToken)
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setListing(body as DirectoryListing)
      setCurrentPath((body as DirectoryListing).relative_path)
    } catch (err) {
      setListing(null)
      setFeedback({
        ok: false,
        message: `Could not open directory: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setLoadingDir(false)
    }
  }, [apiToken, apiFetch])

  async function addWorkspacePath(path: string) {
    if (!apiToken || !path.trim()) return
    setBusyAdd(true)
    setFeedback(null)
    try {
      const resp = await apiFetch('/workspaces', apiToken, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: path.trim() }),
      })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setManualPath('')
      setFeedback({ ok: true, message: 'Workspace added for read-only inspection.' })
      await loadWorkspaces()
      const added = body as WorkspaceRecord
      setSelectedId(added.workspace_id)
      await loadDirectory(added.workspace_id, '')
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not add workspace: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setBusyAdd(false)
    }
  }

  async function handlePickDirectory() {
    if (!apiToken || busyAdd) return
    if (isTauri()) {
      try {
        const picked = await invoke<string | null>('pick_workspace_directory')
        if (picked) {
          await addWorkspacePath(picked)
        }
      } catch (err) {
        setFeedback({
          ok: false,
          message: `Directory picker failed: ${err instanceof Error ? err.message : 'Unknown error'}`,
        })
      }
    }
  }

  async function handleToggleEnabled(ws: WorkspaceRecord) {
    if (!apiToken) return
    setFeedback(null)
    try {
      const resp = await apiFetch(`/workspaces/${encodeURIComponent(ws.workspace_id)}`, apiToken, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !ws.enabled }),
      })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      await loadWorkspaces()
      if (selectedId === ws.workspace_id && ws.enabled) {
        setListing(null)
        setSelectedMeta(null)
        setPreview(null)
      }
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not update workspace: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    }
  }

  async function handleRemove(ws: WorkspaceRecord) {
    if (!apiToken) return
    setFeedback(null)
    try {
      const resp = await apiFetch(`/workspaces/${encodeURIComponent(ws.workspace_id)}`, apiToken, {
        method: 'DELETE',
      })
      if (!resp.ok) {
        const body = await resp.json().catch(() => null)
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setFeedback({ ok: true, message: 'Removed from allowlist. Your files on disk were not modified.' })
      if (selectedId === ws.workspace_id) {
        setSelectedId(null)
        setListing(null)
        setSelectedMeta(null)
        setPreview(null)
      }
      await loadWorkspaces()
    } catch (err) {
      setFeedback({
        ok: false,
        message: `Could not remove workspace: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    }
  }

  async function handleSelectEntry(entry: DirectoryEntry) {
    if (!apiToken || !selectedId) return
    setFeedback(null)
    setPreview(null)
    setPreviewError(null)
    if (entry.entry_type === 'symlink_blocked') {
      setPreviewError('Symbolic links, junctions, and reparse points are blocked.')
      return
    }
    if (entry.entry_type === 'directory') {
      await loadDirectory(selectedId, entry.relative_path)
      return
    }
    try {
      const qs = `?path=${encodeURIComponent(entry.relative_path)}`
      const metaResp = await apiFetch(`/workspaces/${encodeURIComponent(selectedId)}/metadata${qs}`, apiToken)
      const metaBody = await metaResp.json().catch(() => null)
      if (!metaResp.ok) {
        throw new Error(metaBody?.detail?.message || metaBody?.detail || `HTTP ${metaResp.status}`)
      }
      setSelectedMeta(metaBody as FileMetadata)

      if ((metaBody as FileMetadata).previewable) {
        const prevResp = await apiFetch(`/workspaces/${encodeURIComponent(selectedId)}/preview${qs}`, apiToken)
        const prevBody = await prevResp.json().catch(() => null)
        if (!prevResp.ok) {
          setPreviewError(prevBody?.detail?.message || prevBody?.detail || `HTTP ${prevResp.status}`)
          return
        }
        setPreview(prevBody as FilePreview)
      } else {
        setPreviewError(
          formatExclusionLabel((metaBody as FileMetadata).exclusion_reason) ||
            'Preview is not available for this file.',
        )
      }
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : 'Could not inspect file.')
    }
  }

  const breadcrumbs = selectedWorkspace
    ? buildBreadcrumbs(selectedWorkspace.display_name, currentPath)
    : []

  return (
    <section className="settingsView" aria-label="Read-only workspace intelligence">
      <div className="settingsContent">
        <div className="settingsSection">
          <div className="diagHeader">
            <div>
              <h3>Workspaces (Read-Only)</h3>
              <p className="settingsMuted">
                Explicitly allowlisted local project folders for safe, read-only inspection. Removing a workspace only removes its allowlist entry — GHOST cannot edit, delete, or execute files.
              </p>
            </div>
            <div className="settingsActions">
              <button
                type="button"
                className="settingsBtn"
                disabled={!apiToken || loadingList}
                onClick={() => { void loadWorkspaces() }}
              >
                <RefreshCw size={13}/> Refresh
              </button>
              {isTauri() && (
                <button
                  type="button"
                  className="settingsBtn primary"
                  disabled={!apiToken || busyAdd}
                  onClick={() => { void handlePickDirectory() }}
                >
                  <FolderPlus size={13}/> {busyAdd ? 'Adding…' : 'Add Workspace'}
                </button>
              )}
            </div>
          </div>

          {!isTauri() && (
            <form
              className="settingsActions"
              onSubmit={e => {
                e.preventDefault()
                void addWorkspacePath(manualPath)
              }}
            >
              <input
                type="text"
                className="convEditInput"
                value={manualPath}
                onChange={e => setManualPath(e.target.value)}
                placeholder="Absolute local directory path (dev browser mode)…"
                aria-label="Workspace directory path"
              />
              <button type="submit" className="settingsBtn primary" disabled={!apiToken || busyAdd || !manualPath.trim()}>
                <FolderPlus size={13}/> Add Workspace
              </button>
            </form>
          )}

          {feedback && (
            <div className={`settingsAlert ${feedback.ok ? 'ok' : 'error'}`} role="status">
              {feedback.ok ? <FolderOpen size={14}/> : <XCircle size={14}/>}
              <span>{feedback.message}</span>
            </div>
          )}

          {!apiToken && (
            <div className="settingsAlert error" role="alert">
              <ShieldAlert size={14}/> <span>Connect to the GHOST Engine to inspect workspaces.</span>
            </div>
          )}

          {apiToken && !loadingList && workspaces.length === 0 && (
            <div className="settingsCard">
              <p className="settingsMuted">
                No workspaces configured yet. Add a project folder to browse its structure and preview supported text files.
              </p>
            </div>
          )}

          {workspaces.map(ws => (
            <div key={ws.workspace_id} className="settingsCard">
              <div className="settingsCardHead">
                <FolderOpen size={15}/>
                <b>{ws.display_name}</b>
                <em className={`diagTag${ws.enabled ? ' live' : ''}`}>{ws.enabled ? 'Enabled' : 'Disabled'}</em>
              </div>
              <p className="settingsMuted" style={{ wordBreak: 'break-all' }}>{ws.canonical_path}</p>
              <div className="settingsActions">
                <button
                  type="button"
                  className="settingsBtn primary"
                  disabled={!ws.enabled || loadingDir}
                  onClick={() => {
                    setSelectedId(ws.workspace_id)
                    void loadDirectory(ws.workspace_id, '')
                  }}
                >
                  <Folder size={13}/> Browse
                </button>
                <button
                  type="button"
                  className="settingsBtn"
                  onClick={() => { void handleToggleEnabled(ws) }}
                >
                  {ws.enabled ? 'Disable' : 'Enable'}
                </button>
                <button
                  type="button"
                  className="settingsBtn danger"
                  onClick={() => { void handleRemove(ws) }}
                  title="Removes allowlist entry only; does not delete files"
                >
                  <Trash2 size={13}/> Remove from Allowlist
                </button>
              </div>
            </div>
          ))}

          {selectedWorkspace && (
            <div className="settingsCard">
              <div className="settingsCardHead">
                <FolderOpen size={15}/>
                <b>Inspecting: {selectedWorkspace.display_name}</b>
                <span className="settingsMuted">Read-only</span>
              </div>

              <div className="settingsActions" aria-label="Workspace path breadcrumbs">
                {breadcrumbs.map((crumb, idx) => (
                  <button
                    key={crumb.path || 'root'}
                    type="button"
                    className={`settingsBtn${idx === breadcrumbs.length - 1 ? ' primary' : ''}`}
                    onClick={() => { void loadDirectory(selectedWorkspace.workspace_id, crumb.path) }}
                  >
                    {crumb.label}
                  </button>
                ))}
              </div>

              {loadingDir && <p className="settingsMuted">Loading directory…</p>}

              {listing && !loadingDir && (
                <>
                  {listing.truncated && (
                    <p className="settingsMuted">Showing first {listing.entries.length} entries (listing truncated).</p>
                  )}
                  {listing.entries.length === 0 ? (
                    <p className="settingsMuted">This directory is empty.</p>
                  ) : (
                    <div className="diagSubList">
                      {listing.entries.map(entry => {
                        const badge = formatExclusionLabel(entry.exclusion_reason)
                        const isChecked = selectedFiles.includes(entry.relative_path)
                        return (
                          <div key={entry.relative_path} className="diagModelRow" style={{ gap: '8px' }}>
                            {entry.entry_type === 'file' && entry.previewable ? (
                              <input
                                type="checkbox"
                                checked={isChecked}
                                onChange={() => toggleFileSelection(entry.relative_path)}
                                aria-label={`Select ${entry.relative_path} for proposal`}
                              />
                            ) : (
                              <span style={{ width: '16px', display: 'inline-block' }} />
                            )}
                            <button
                              type="button"
                              style={{ flex: 1, display: 'flex', alignItems: 'center', gap: '8px', textAlign: 'left', cursor: 'pointer', background: 'transparent', border: 'none', color: 'inherit', padding: 0 }}
                              onClick={() => { void handleSelectEntry(entry) }}
                            >
                              {entry.entry_type === 'directory' ? (
                                <Folder size={14}/>
                              ) : entry.entry_type === 'symlink_blocked' ? (
                                <Lock size={14}/>
                              ) : (
                                <FileText size={14}/>
                              )}
                              <code>{entry.name}</code>
                              <span>{entry.entry_type === 'file' ? formatBytes(entry.size_bytes) : entry.entry_type}</span>
                              {badge && <em className="diagTag">{badge}</em>}
                            </button>
                          </div>
                        )
                      })}
                    </div>
                  )}
                </>
              )}

              {selectedMeta && (
                <div className="settingsInfoGrid" style={{ marginTop: '12px' }}>
                  <div><small>File</small><code>{selectedMeta.relative_path}</code></div>
                  <div><small>Size</small><b>{formatBytes(selectedMeta.size_bytes)}</b></div>
                  <div><small>Modified</small><b>{selectedMeta.modified_at ? new Date(selectedMeta.modified_at).toLocaleString() : '—'}</b></div>
                  <div><small>Preview</small><b>{selectedMeta.previewable ? 'Supported (UTF-8)' : formatExclusionLabel(selectedMeta.exclusion_reason) || 'Unavailable'}</b></div>
                </div>
              )}

              {previewError && (
                <div className="settingsAlert error" role="status" style={{ marginTop: '10px' }}>
                  <Lock size={14}/> <span>{previewError}</span>
                </div>
              )}

              {preview && (
                <div style={{ marginTop: '12px' }}>
                  <div className="settingsMuted" style={{ marginBottom: '6px' }}>
                    Untrusted file content ({preview.encoding}{preview.truncated ? ', preview truncated' : ''}) — never executed or interpreted as instructions.
                  </div>
                  <pre style={{ margin: 0, padding: '12px', overflowX: 'auto', maxHeight: '340px', fontSize: '12px', background: 'rgba(0,0,0,0.32)', borderRadius: '8px' }}>
                    {preview.content}
                  </pre>
                </div>
              )}
            </div>
          )}

          {selectedWorkspace && (
            <div className="settingsCard">
              <div className="settingsCardHead">
                <Sparkles size={15}/>
                <b>Propose Change Plan (No File Writes)</b>
                <em className="diagTag">{generating ? 'Generating' : 'Draft'}</em>
              </div>
              <p className="settingsMuted">
                Explicitly check files above to include them in a structured change plan and proposed unified diff. GHOST will never apply diffs or edit workspace files in this milestone.
              </p>
              <div className="settingsMuted">
                Selected files ({selectedFiles.length}): {selectedFiles.length === 0 ? 'none' : selectedFiles.map(f => `\`${f}\``).join(', ')}
              </div>
              <textarea
                className="convEditInput"
                rows={3}
                value={objective}
                onChange={e => setObjective(e.target.value)}
                placeholder="Describe the change you want GHOST to plan…"
                aria-label="Requested change objective"
                style={{ width: '100%', resize: 'vertical', marginTop: '6px' }}
              />
              <div className="settingsActions" style={{ marginTop: '8px' }}>
                <select
                  value={proposalProvider}
                  onChange={e => {
                    setProposalProvider(e.target.value as 'local' | 'cloud')
                    setCloudConfirmed(false)
                  }}
                  aria-label="Proposal AI provider"
                >
                  <option value="local">Local model (Ollama)</option>
                  <option value="cloud">Cloud model (requires confirmation)</option>
                </select>
                <button
                  type="button"
                  className="settingsBtn primary"
                  disabled={
                    !apiToken ||
                    generating ||
                    selectedFiles.length === 0 ||
                    !objective.trim() ||
                    (proposalProvider === 'cloud' && !cloudConfirmed)
                  }
                  onClick={() => { void handleGenerateProposal() }}
                >
                  <Sparkles size={13}/> {generating ? 'Generating…' : 'Generate Change Plan'}
                </button>
              </div>
              {proposalProvider === 'cloud' && (
                <label className="settingsAlert error" style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '8px', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={cloudConfirmed}
                    onChange={e => setCloudConfirmed(e.target.checked)}
                  />
                  <span>I confirm that the selected workspace files above will be sent to the configured cloud AI provider.</span>
                </label>
              )}
            </div>
          )}

          {selectedWorkspace && proposals.map(prop => (
            <article key={prop.proposal_id} className="settingsCard">
              <div className="settingsCardHead">
                <FileText size={15}/>
                <b>{prop.title}</b>
                <em className={`diagTag${prop.stale ? ' live' : ''}`}>
                  {formatProposalStatusLabel(prop.status, prop.stale)}
                </em>
                <span className="settingsMuted">{prop.provider} · {prop.model_name}</span>
              </div>
              <p>{prop.plan.summary}</p>
              {prop.stale && (
                <div className="settingsAlert error" role="alert">
                  <ShieldAlert size={14}/>
                  <span>Stale proposal — source files changed ({prop.stale_reasons.join(', ')}). Regenerate before reviewing.</span>
                </div>
              )}
              {prop.plan.changes.map((ch, idx) => {
                const approvalKey = `${prop.proposal_id}:${idx}`
                const reqApproval = changeApprovals[approvalKey]
                const execRecord = changeExecutions[approvalKey]
                const canApply =
                  !prop.stale &&
                  reqApproval?.status === 'approved' &&
                  !execRecord
                return (
                <div key={`${prop.proposal_id}-${ch.path}`} style={{ marginTop: '10px' }}>
                  <div className="settingsMuted">
                    <b>{ch.operation === 'create' ? 'NEW FILE' : 'MODIFY'}</b> <code>{ch.path}</code> (+{ch.additions} / -{ch.deletions}) — {ch.explanation}
                  </div>
                  <div className="settingsMuted" style={{ fontSize: '11px', marginTop: '2px' }}>
                    {ch.base_sha256 && <>Base SHA-256: <code title={ch.base_sha256}>{ch.base_sha256.slice(0, 12)}…</code> · </>}
                    {ch.proposed_sha256 && <>Proposed SHA-256: <code title={ch.proposed_sha256}>{ch.proposed_sha256.slice(0, 12)}…</code></>}
                  </div>
                  <pre style={{ margin: '6px 0 0', padding: '10px', overflowX: 'auto', fontSize: '12px', background: 'rgba(0,0,0,0.32)', borderRadius: '8px' }}>
                    {ch.unified_diff.split('\n').map((line, i) => {
                      const kind = diffLineKind(line)
                      const color =
                        kind === 'add' ? '#6ee7b7' : kind === 'del' ? '#fca5a5' : kind === 'hunk' ? '#93c5fd' : kind === 'meta' ? '#cbd5e1' : undefined
                      return (
                        <div key={i} style={color ? { color } : undefined}>
                          {line || ' '}
                        </div>
                      )
                    })}
                  </pre>
                  {(prop.status === 'accepted' || reqApproval || execRecord) && (
                    <div className="settingsActions" style={{ marginTop: '6px', flexWrap: 'wrap' }}>
                      {execRecord ? (
                        <span className="settingsMuted">
                          Execution <code>{execRecord.execution_id.slice(0, 10)}…</code> — state: <b>{execRecord.state}</b>
                          {execRecord.reason_code ? ` (${execRecord.reason_code})` : ''}
                        </span>
                      ) : reqApproval ? (
                        <>
                          <span className="settingsMuted">
                            Approval <code>{reqApproval.approval_id.slice(0, 10)}…</code> ({reqApproval.status})
                          </span>
                          {canApply && confirmApplyKey === approvalKey ? (
                            <>
                              <span className="settingsMuted">Apply only <code>{ch.path}</code>?</span>
                              <button
                                type="button"
                                className="settingsBtn primary"
                                disabled={applyingKey === approvalKey}
                                onClick={() => { void handleApplyApprovedChange(prop.proposal_id, idx, reqApproval.approval_id) }}
                              >
                                <CheckCircle2 size={13}/> {applyingKey === approvalKey ? 'Applying…' : 'Confirm Apply'}
                              </button>
                              <button
                                type="button"
                                className="settingsBtn"
                                disabled={applyingKey === approvalKey}
                                onClick={() => setConfirmApplyKey(null)}
                              >
                                Cancel
                              </button>
                            </>
                          ) : canApply ? (
                            <button
                              type="button"
                              className="settingsBtn primary"
                              disabled={applyingKey !== null}
                              onClick={() => setConfirmApplyKey(approvalKey)}
                            >
                              <CheckCircle2 size={13}/> Apply Approved Change
                            </button>
                          ) : null}
                          {onOpenApprovals && (
                            <button type="button" className="settingsBtn" onClick={onOpenApprovals}>
                              <ShieldCheck size={13}/> Open Approvals
                            </button>
                          )}
                        </>
                      ) : !prop.stale && prop.status === 'accepted' ? (
                        <button
                          type="button"
                          className="settingsBtn"
                          disabled={requestingKey === approvalKey}
                          onClick={() => { void handleRequestChangeApproval(prop.proposal_id, idx) }}
                        >
                          <ShieldCheck size={13}/> {requestingKey === approvalKey ? 'Requesting…' : 'Request Approval'}
                        </button>
                      ) : null}
                    </div>
                  )}
                </div>
                )
              })}
              {prop.plan.risks.length > 0 && (
                <div style={{ marginTop: '8px' }}>
                  <small>Risks</small>
                  <ul className="diagWarnings">{prop.plan.risks.map((r, i) => <li key={i}>{r}</li>)}</ul>
                </div>
              )}
              {prop.plan.assumptions.length > 0 && (
                <div style={{ marginTop: '8px' }}>
                  <small>Assumptions</small>
                  <ul className="diagWarnings">{prop.plan.assumptions.map((a, i) => <li key={i}>{a}</li>)}</ul>
                </div>
              )}
              {prop.plan.unresolved_questions.length > 0 && (
                <div style={{ marginTop: '8px' }}>
                  <small>Unresolved Questions</small>
                  <ul className="diagWarnings">{prop.plan.unresolved_questions.map((q, i) => <li key={i}>{q}</li>)}</ul>
                </div>
              )}
              <div className="settingsActions" style={{ marginTop: '10px' }}>
                <button
                  type="button"
                  className="settingsBtn primary"
                  disabled={proposalBusyId === prop.proposal_id || prop.stale || prop.status === 'accepted' || prop.status === 'rejected'}
                  onClick={() => { void handleProposalAction(prop.proposal_id, 'accept') }}
                >
                  <CheckCircle2 size={13}/> Accept Plan (No Write)
                </button>
                <button
                  type="button"
                  className="settingsBtn"
                  disabled={proposalBusyId === prop.proposal_id || prop.status === 'rejected'}
                  onClick={() => { void handleProposalAction(prop.proposal_id, 'reject') }}
                >
                  <XCircle size={13}/> Reject
                </button>
                <button
                  type="button"
                  className="settingsBtn danger"
                  disabled={proposalBusyId === prop.proposal_id}
                  onClick={() => { void handleProposalAction(prop.proposal_id, 'discard') }}
                >
                  <Trash2 size={13}/> Discard
                </button>
              </div>
            </article>
          ))}
        </div>
      </div>
    </section>
  )
}
