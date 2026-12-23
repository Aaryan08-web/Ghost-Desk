import { useCallback, useEffect, useState } from 'react'
import { CheckCircle2, RefreshCw, ShieldAlert, XCircle } from 'lucide-react'

type AuditEventItem = {
  seq: number
  event_id: string
  event_type: string
  occurred_at: string
  principal_id: string
  session_id: string
  approval_id: string | null
  tool_name: string | null
  tool_version: string | null
  risk_level: string | null
  required_scopes: string[]
  action_digest: string | null
  prev_event_hash: string
  event_hash: string
}

type ChainStatus = {
  valid: boolean
  checked_events: number
  head_hash: string
  error_seq: number | null
  reason: string | null
}

type AuditViewProps = {
  apiToken: string | null
  apiFetch: (path: string, token: string, init?: RequestInit) => Promise<Response>
}

const EVENT_TYPE_OPTIONS = [
  '',
  'approval_requested',
  'approval_approved',
  'approval_denied',
  'approval_expired',
  'approval_revoked',
  'approval_consumed',
  'emergency_stop_activated',
  'emergency_stop_cleared',
  'workspace_change_applied',
  'workspace_change_recovered',
  'workspace_change_interrupted',
  'workspace_change_failed',
  'memory_created',
  'memory_updated',
  'memory_deleted',
]

export function AuditView({ apiToken, apiFetch }: AuditViewProps) {
  const [events, setEvents] = useState<AuditEventItem[]>([])
  const [chain, setChain] = useState<ChainStatus | null>(null)
  const [eventType, setEventType] = useState('')
  const [approvalFilter, setApprovalFilter] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const loadAudit = useCallback(async () => {
    if (!apiToken) return
    setLoading(true)
    setError(null)
    try {
      const params = new URLSearchParams({ limit: '50', offset: '0' })
      if (eventType) params.set('event_type', eventType)
      if (approvalFilter.trim()) params.set('approval_id', approvalFilter.trim())
      const resp = await apiFetch(`/audit/events?${params.toString()}`, apiToken)
      if (!resp.ok) {
        const body = await resp.json().catch(() => null)
        throw new Error(body?.detail || `HTTP ${resp.status}`)
      }
      const data = (await resp.json()) as { events: AuditEventItem[]; chain: ChainStatus }
      setEvents(data.events)
      setChain(data.chain)
    } catch (err) {
      setError(`Could not load audit trail: ${err instanceof Error ? err.message : 'Unknown error'}`)
    } finally {
      setLoading(false)
    }
  }, [apiToken, apiFetch, eventType, approvalFilter])

  useEffect(() => {
    void loadAudit()
  }, [loadAudit])

  return (
    <section className="settingsView" aria-label="Safety audit trail">
      <div className="settingsContent">
        <div className="settingsSection">
          <div className="diagHeader">
            <div>
              <h3>Safety Audit Trail</h3>
              <p className="settingsMuted">
                Append-only, hash-chained approval and workspace execution log. <code>approval_consumed</code> means a single-use approval token was consumed; <code>workspace_change_applied</code> and <code>workspace_change_recovered</code> confirm an approved file change reached disk.
              </p>
            </div>
            <button
              type="button"
              className="settingsBtn"
              disabled={!apiToken || loading}
              onClick={() => { void loadAudit() }}
            >
              <RefreshCw size={13}/> {loading ? 'Refreshing…' : 'Refresh'}
            </button>
          </div>

          {chain && (
            <div className={`settingsAlert ${chain.valid ? 'ok' : 'error'}`} role="status">
              {chain.valid ? <CheckCircle2 size={14}/> : <XCircle size={14}/>}
              <span>
                {chain.valid
                  ? `Hash chain verified (${chain.checked_events} event${chain.checked_events === 1 ? '' : 's'}).`
                  : `Hash chain verification failed at seq ${chain.error_seq ?? '?'} (${chain.reason ?? 'unknown'}).`}
              </span>
            </div>
          )}

          <div className="settingsActions">
            <select
              value={eventType}
              onChange={e => setEventType(e.target.value)}
              aria-label="Filter by audit event type"
            >
              {EVENT_TYPE_OPTIONS.map(opt => (
                <option key={opt || 'all'} value={opt}>
                  {opt || 'All event types'}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={approvalFilter}
              onChange={e => setApprovalFilter(e.target.value)}
              placeholder="Filter by approval ID…"
              aria-label="Filter by approval ID"
              className="convEditInput"
              style={{ maxWidth: '260px' }}
            />
          </div>

          {error && (
            <div className="settingsAlert error" role="alert">
              <XCircle size={14}/> <span>{error}</span>
            </div>
          )}

          {!apiToken && (
            <div className="settingsAlert error" role="alert">
              <ShieldAlert size={14}/> <span>Connect to the GHOST Engine to inspect audit events.</span>
            </div>
          )}

          {apiToken && !loading && events.length === 0 && (
            <div className="settingsCard">
              <p className="settingsMuted">No audit events match the current filter.</p>
            </div>
          )}

          {events.map(ev => (
            <article key={ev.event_id} className="settingsCard">
              <div className="settingsCardHead">
                <b>#{ev.seq} · {ev.event_type}</b>
                <span className="settingsMuted">{new Date(ev.occurred_at).toLocaleString()}</span>
                {ev.risk_level && <em className="diagTag">{ev.risk_level}</em>}
              </div>
              <div className="settingsInfoGrid">
                <div><small>Approval ID</small><code>{ev.approval_id ?? '—'}</code></div>
                <div><small>Tool</small><b>{ev.tool_name ? `${ev.tool_name}${ev.tool_version ? ` v${ev.tool_version}` : ''}` : '—'}</b></div>
                <div><small>Principal / Session</small><b>{ev.principal_id} · {ev.session_id}</b></div>
                <div><small>Event Hash</small><code title={ev.event_hash}>{ev.event_hash.slice(0, 16)}…</code></div>
              </div>
            </article>
          ))}
        </div>
      </div>
    </section>
  )
}
