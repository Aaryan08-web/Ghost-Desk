import { useCallback, useEffect, useState } from 'react'
import { CheckCircle2, RefreshCw, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react'

type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'consumed' | 'revoked'

export type ApprovalSummary = {
  approval_id: string
  tool_name: string
  tool_version: string
  tool_description: string
  risk_level: string
  required_scopes: string[]
  principal_id: string
  session_id: string
  arguments: Record<string, unknown>
  action_digest: string
  status: ApprovalStatus
  created_at: string
  expires_at: string
  decided_at: string | null
  consumed_at: string | null
  revoked_at: string | null
}

export type EmergencyStopState = {
  active: boolean
  generation: number
  activated_at: string | null
  activated_by_principal: string | null
  activated_by_session: string | null
  cleared_at: string | null
  cleared_by_principal: string | null
  cleared_by_session: string | null
  updated_at: string
}

type ApprovalsViewProps = {
  apiToken: string | null
  apiFetch: (path: string, token: string, init?: RequestInit) => Promise<Response>
  emergencyStop: EmergencyStopState | null
  emergencyStopError: string | null
  onRefreshEmergencyStop: () => Promise<void>
}

const CLEAR_PHRASE = 'CLEAR GHOST EMERGENCY STOP'

const FILTER_OPTIONS: { value: 'all' | ApprovalStatus; label: string }[] = [
  { value: 'pending', label: 'Pending' },
  { value: 'all', label: 'All' },
  { value: 'approved', label: 'Approved' },
  { value: 'denied', label: 'Denied' },
  { value: 'expired', label: 'Expired' },
  { value: 'consumed', label: 'Consumed' },
  { value: 'revoked', label: 'Revoked' },
]

export function ApprovalsView({
  apiToken,
  apiFetch,
  emergencyStop,
  emergencyStopError,
  onRefreshEmergencyStop,
}: ApprovalsViewProps) {
  const [filter, setFilter] = useState<'all' | ApprovalStatus>('pending')
  const [items, setItems] = useState<ApprovalSummary[]>([])
  const [loading, setLoading] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [feedback, setFeedback] = useState<{ ok: boolean; message: string } | null>(null)
  const [confirmActivate, setConfirmActivate] = useState(false)
  const [confirmClear, setConfirmClear] = useState(false)
  const [clearPhrase, setClearPhrase] = useState('')
  const [stopBusy, setStopBusy] = useState(false)

  async function handleActivateStop() {
    if (!apiToken || stopBusy) return
    setStopBusy(true)
    setFeedback(null)
    try {
      const resp = await apiFetch('/safety/emergency-stop/activate', apiToken, { method: 'POST' })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setConfirmActivate(false)
      setFeedback({ ok: true, message: body?.message || 'Emergency stop activated.' })
      await onRefreshEmergencyStop()
      await loadApprovals()
    } catch (error) {
      setFeedback({
        ok: false,
        message: `Could not activate emergency stop: ${error instanceof Error ? error.message : 'Unknown error'}`,
      })
    } finally {
      setStopBusy(false)
    }
  }

  async function handleClearStop() {
    if (!apiToken || stopBusy) return
    setStopBusy(true)
    setFeedback(null)
    try {
      const resp = await apiFetch('/safety/emergency-stop/clear', apiToken, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmation: clearPhrase }),
      })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setConfirmClear(false)
      setClearPhrase('')
      setFeedback({ ok: true, message: body?.message || 'Emergency stop cleared.' })
      await onRefreshEmergencyStop()
      await loadApprovals()
    } catch (error) {
      setFeedback({
        ok: false,
        message: `Could not clear emergency stop: ${error instanceof Error ? error.message : 'Unknown error'}`,
      })
    } finally {
      setStopBusy(false)
    }
  }

  const loadApprovals = useCallback(async () => {
    if (!apiToken) return
    setLoading(true)
    setFeedback(null)
    try {
      const qs = filter === 'all' ? '' : `?status=${encodeURIComponent(filter)}`
      const resp = await apiFetch(`/approvals${qs}`, apiToken)
      if (!resp.ok) {
        const body = await resp.json().catch(() => null)
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      const data = (await resp.json()) as ApprovalSummary[]
      setItems(data)
    } catch (error) {
      setFeedback({
        ok: false,
        message: `Could not load approvals: ${error instanceof Error ? error.message : 'Unknown error'}`,
      })
    } finally {
      setLoading(false)
    }
  }, [apiToken, apiFetch, filter])

  useEffect(() => {
    void loadApprovals()
  }, [loadApprovals])

  async function decide(approvalId: string, action: 'approve' | 'deny') {
    if (!apiToken || busyId) return
    setBusyId(approvalId)
    setFeedback(null)
    try {
      const resp = await apiFetch(`/approvals/${encodeURIComponent(approvalId)}/${action}`, apiToken, {
        method: 'POST',
      })
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      setFeedback({
        ok: true,
        message:
          action === 'approve'
            ? 'Approval recorded. No tool action was executed.'
            : 'Approval request denied.',
      })
      await loadApprovals()
    } catch (error) {
      setFeedback({
        ok: false,
        message: `Could not ${action} request: ${error instanceof Error ? error.message : 'Unknown error'}`,
      })
    } finally {
      setBusyId(null)
    }
  }

  return (
    <section className="settingsView" aria-label="Action approvals">
      <div className="settingsContent">
        <div className="settingsSection">
          <div className="diagHeader">
            <div>
              <h3>Action Approvals</h3>
              <p className="settingsMuted">
                Review exact-action requests from trusted policy evaluation. Approving a request records your consent only — GHOST does not execute approved actions automatically.
              </p>
            </div>
            <button
              type="button"
              className="settingsBtn"
              disabled={!apiToken || loading}
              onClick={() => { void loadApprovals() }}
            >
              <RefreshCw size={13}/> {loading ? 'Refreshing…' : 'Refresh'}
            </button>
          </div>

          <div className="settingsCard">
            <div className="settingsCardHead">
              <ShieldAlert size={15}/>
              <b>Emergency Stop</b>
              <em className={`diagTag${emergencyStop?.active ? ' live' : ''}`}>
                {emergencyStopError
                  ? 'Status unavailable'
                  : emergencyStop === null
                    ? 'Loading…'
                    : emergencyStop.active
                      ? 'ACTIVE'
                      : 'Inactive'}
              </em>
            </div>
            <p className="settingsMuted">
              {emergencyStop?.active
                ? `Emergency stop has been active since ${emergencyStop.activated_at ? new Date(emergencyStop.activated_at).toLocaleString() : 'unknown time'}. Tool approvals are blocked and previously revoked approvals cannot be restored. Ordinary chat, settings, and audit remain available.`
                : 'Blocks tool approval requests and revokes pending/approved actions. Does not stop ordinary chat or shut down GHOST.'}
            </p>
            {emergencyStopError && (
              <div className="settingsAlert error" role="alert">
                <XCircle size={14}/> <span>{emergencyStopError}</span>
              </div>
            )}
            <div className="settingsActions">
              {!emergencyStop?.active ? (
                <button
                  type="button"
                  className="settingsBtn danger"
                  disabled={!apiToken || stopBusy || emergencyStop === null || Boolean(emergencyStopError)}
                  onClick={() => { setConfirmActivate(true); setConfirmClear(false) }}
                >
                  <ShieldAlert size={13}/> Activate Emergency Stop
                </button>
              ) : (
                <button
                  type="button"
                  className="settingsBtn primary"
                  disabled={!apiToken || stopBusy}
                  onClick={() => { setConfirmClear(true); setConfirmActivate(false) }}
                >
                  <ShieldCheck size={13}/> Clear Emergency Stop
                </button>
              )}
              <button
                type="button"
                className="settingsBtn"
                disabled={!apiToken || stopBusy}
                onClick={() => { void onRefreshEmergencyStop() }}
              >
                <RefreshCw size={13}/> Refresh State
              </button>
            </div>
            {confirmActivate && (
              <div className="settingsAlert error" role="alertdialog" aria-label="Confirm activate emergency stop">
                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', width: '100%' }}>
                  <span>Activating emergency stop immediately revokes all pending and approved requests. Ordinary chat continues working.</span>
                  <div className="settingsActions">
                    <button type="button" className="settingsBtn danger" disabled={stopBusy} onClick={() => { void handleActivateStop() }}>
                      Confirm Activate
                    </button>
                    <button type="button" className="settingsBtn" disabled={stopBusy} onClick={() => setConfirmActivate(false)}>
                      Cancel
                    </button>
                  </div>
                </div>
              </div>
            )}
            {confirmClear && (
              <div className="settingsAlert error" role="alertdialog" aria-label="Confirm clear emergency stop">
                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', width: '100%' }}>
                  <span>Type <code>{CLEAR_PHRASE}</code> to clear the emergency stop. Previously revoked approvals stay invalid.</span>
                  <input
                    type="text"
                    className="convEditInput"
                    value={clearPhrase}
                    onChange={e => setClearPhrase(e.target.value)}
                    placeholder={CLEAR_PHRASE}
                    aria-label="Emergency stop confirmation phrase"
                  />
                  <div className="settingsActions">
                    <button
                      type="button"
                      className="settingsBtn primary"
                      disabled={stopBusy || clearPhrase !== CLEAR_PHRASE}
                      onClick={() => { void handleClearStop() }}
                    >
                      Confirm Clear
                    </button>
                    <button
                      type="button"
                      className="settingsBtn"
                      disabled={stopBusy}
                      onClick={() => { setConfirmClear(false); setClearPhrase('') }}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="settingsActions" role="tablist" aria-label="Filter approvals by status">
            {FILTER_OPTIONS.map(opt => (
              <button
                key={opt.value}
                type="button"
                role="tab"
                aria-selected={filter === opt.value}
                className={`settingsBtn${filter === opt.value ? ' primary' : ''}`}
                onClick={() => setFilter(opt.value)}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {feedback && (
            <div className={`settingsAlert ${feedback.ok ? 'ok' : 'error'}`} role="status">
              {feedback.ok ? <CheckCircle2 size={14}/> : <XCircle size={14}/>}
              <span>{feedback.message}</span>
            </div>
          )}

          {!apiToken && (
            <div className="settingsAlert error" role="alert">
              <ShieldAlert size={14}/> <span>Connect to the GHOST Engine to review approval requests.</span>
            </div>
          )}

          {apiToken && !loading && items.length === 0 && (
            <div className="settingsCard">
              <p className="settingsMuted">
                No {filter === 'all' ? '' : `${filter} `}approval requests.
              </p>
            </div>
          )}

          {items.map(item => (
            <article key={item.approval_id} className="settingsCard">
              <div className="settingsCardHead">
                <ShieldCheck size={15}/>
                <b>{item.tool_name}</b>
                <span className="settingsMuted">v{item.tool_version}</span>
                <em className={`diagTag${item.status === 'pending' ? ' live' : ''}`}>{item.status}</em>
              </div>
              <p>{item.tool_description}</p>
              <div className="settingsInfoGrid">
                <div><small>Risk Level</small><b>{item.risk_level}</b></div>
                <div><small>Required Scopes</small><b>{item.required_scopes.length > 0 ? item.required_scopes.join(', ') : 'None'}</b></div>
                <div><small>Principal / Session</small><b>{item.principal_id} · {item.session_id}</b></div>
                <div><small>Expires At</small><b>{new Date(item.expires_at).toLocaleString()}</b></div>
                <div style={{ gridColumn: '1 / -1' }}>
                  <small>Action Digest (SHA-256)</small>
                  <code title={item.action_digest}>{item.action_digest}</code>
                </div>
              </div>
              <div>
                <small>Validated Arguments</small>
                <pre style={{ margin: '6px 0 0', padding: '10px', overflowX: 'auto', fontSize: '12px', background: 'rgba(0,0,0,0.28)', borderRadius: '8px' }}>
                  {JSON.stringify(item.arguments, null, 2)}
                </pre>
              </div>
              {item.status === 'pending' && (
                <div className="settingsActions">
                  <button
                    type="button"
                    className="settingsBtn primary"
                    disabled={busyId === item.approval_id || Boolean(emergencyStop?.active)}
                    onClick={() => { void decide(item.approval_id, 'approve') }}
                  >
                    <CheckCircle2 size={13}/> Approve (Record Only)
                  </button>
                  <button
                    type="button"
                    className="settingsBtn danger"
                    disabled={busyId === item.approval_id || Boolean(emergencyStop?.active)}
                    onClick={() => { void decide(item.approval_id, 'deny') }}
                  >
                    <XCircle size={13}/> Deny
                  </button>
                </div>
              )}
            </article>
          ))}
        </div>
      </div>
    </section>
  )
}
