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

type ApprovalsViewProps = {
  apiToken: string | null
  apiFetch: (path: string, token: string, init?: RequestInit) => Promise<Response>
}

const FILTER_OPTIONS: { value: 'all' | ApprovalStatus; label: string }[] = [
  { value: 'pending', label: 'Pending' },
  { value: 'all', label: 'All' },
  { value: 'approved', label: 'Approved' },
  { value: 'denied', label: 'Denied' },
  { value: 'expired', label: 'Expired' },
  { value: 'consumed', label: 'Consumed' },
  { value: 'revoked', label: 'Revoked' },
]

export function ApprovalsView({ apiToken, apiFetch }: ApprovalsViewProps) {
  const [filter, setFilter] = useState<'all' | ApprovalStatus>('pending')
  const [items, setItems] = useState<ApprovalSummary[]>([])
  const [loading, setLoading] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [feedback, setFeedback] = useState<{ ok: boolean; message: string } | null>(null)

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
                    disabled={busyId === item.approval_id}
                    onClick={() => { void decide(item.approval_id, 'approve') }}
                  >
                    <CheckCircle2 size={13}/> Approve (Record Only)
                  </button>
                  <button
                    type="button"
                    className="settingsBtn danger"
                    disabled={busyId === item.approval_id}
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
