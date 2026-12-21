import { useCallback, useEffect, useRef, useState } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { Activity, AudioWaveform, BrainCircuit, Cpu, Globe2, MessageSquare, Mic, RefreshCw, Send, Settings2, ShieldCheck, Sparkles } from 'lucide-react'

const API = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000/api'
// Dev-only browser fallback token. Statically eliminated in production builds.
const DEV_BROWSER_TOKEN = import.meta.env.DEV ? (import.meta.env.VITE_DEV_API_TOKEN as string | undefined) : undefined
const POLL_INTERVAL_MS = 850
const CONFIG_RETRY_DELAYS_MS = [500, 1000, 2000]

type Message = { role: 'user' | 'assistant'; content: string }
type LifecycleState = 'starting' | 'ready' | 'failed' | 'stopping' | 'stopped'
type ConfigState = 'loading' | 'ready' | 'failed'
type BackendStatus = {
  state: LifecycleState
  message: string
  pid: number | null
  instance_id: string | null
  attempt: number
  retry_allowed: boolean
}
type ApiSession = {
  instance_id: string
  api_token: string
}

const STATE_LABELS: Record<LifecycleState, string> = {
  starting: 'Connecting to GHOST Engine…',
  ready: 'Backend connected',
  failed: 'Backend unavailable',
  stopping: 'Shutting down…',
  stopped: 'Backend stopped',
}

function apiFetch(path: string, token: string, init?: RequestInit): Promise<Response> {
  const headers = new Headers(init?.headers)
  headers.set('Authorization', `Bearer ${token}`)
  return fetch(`${API}${path}`, { ...init, headers })
}

export default function App() {
  const [messages, setMessages] = useState<Message[]>([{ role: 'assistant', content: 'Good day. GHOST desktop is online. Choose a model and start a conversation.' }])
  const [text, setText] = useState('')
  const [provider, setProvider] = useState<'local' | 'cloud'>('local')
  const [conversationId, setConversationId] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [backend, setBackend] = useState<BackendStatus>({
    state: 'starting',
    message: 'Connecting to GHOST Engine…',
    pid: null,
    instance_id: null,
    attempt: 0,
    retry_allowed: false,
  })
  const [configState, setConfigState] = useState<ConfigState>('loading')
  const [modelInfo, setModelInfo] = useState('Loading model configuration')
  const [retrying, setRetrying] = useState(false)
  const [configReloadToken, setConfigReloadToken] = useState(0)
  const [sessionInstanceId, setSessionInstanceId] = useState<string | null>(null)

  const mountedRef = useRef(true)
  const apiSessionRef = useRef<ApiSession | null>(null)
  const configRunIdRef = useRef(0)
  const configAbortRef = useRef<AbortController | null>(null)
  const configTimerRef = useRef<number | null>(null)

  const clearApiSession = useCallback(() => {
    apiSessionRef.current = null
    setSessionInstanceId(null)
  }, [])

  const cancelPendingConfig = useCallback(() => {
    configRunIdRef.current += 1
    if (configTimerRef.current !== null) {
      window.clearTimeout(configTimerRef.current)
      configTimerRef.current = null
    }
    if (configAbortRef.current !== null) {
      configAbortRef.current.abort()
      configAbortRef.current = null
    }
  }, [])

  useEffect(() => {
    mountedRef.current = true
    const inTauri = isTauri()
    const abortController = new AbortController()

    async function pollStatus() {
      if (!mountedRef.current) return
      if (inTauri) {
        try {
          const next = await invoke<BackendStatus>('backend_status')
          if (!mountedRef.current) return
          setBackend(prev => {
            if (prev.instance_id !== next.instance_id || next.state !== 'ready') {
              clearApiSession()
            }
            if (
              prev.state === next.state
              && prev.message === next.message
              && prev.pid === next.pid
              && prev.instance_id === next.instance_id
              && prev.attempt === next.attempt
              && prev.retry_allowed === next.retry_allowed
            ) {
              return prev
            }
            return next
          })
          if (next.state !== 'ready') {
            setConfigState('loading')
            if (next.state === 'starting') setModelInfo('Loading model configuration')
            else if (next.state === 'failed') setModelInfo('Backend unavailable')
            else if (next.state === 'stopping') setModelInfo('Shutting down…')
            else if (next.state === 'stopped') setModelInfo('Backend stopped')
          }
        } catch {
          if (!mountedRef.current) return
          clearApiSession()
          setConfigState('loading')
          setModelInfo('Backend unavailable')
          setBackend(prev => ({
            ...prev,
            state: 'failed',
            message: 'Unable to query GHOST backend status.',
            retry_allowed: true,
          }))
        }
        return
      }

      // Browser-only development fallback: requires an explicit dev token; never bypasses auth.
      if (!DEV_BROWSER_TOKEN) {
        clearApiSession()
        setConfigState('loading')
        setModelInfo('Browser development token not configured')
        setBackend({
          state: 'failed',
          message: 'Run inside Tauri desktop app, or configure VITE_DEV_API_TOKEN for dev browser testing.',
          pid: null,
          instance_id: null,
          attempt: 1,
          retry_allowed: false,
        })
        return
      }

      try {
        const res = await apiFetch('/health', DEV_BROWSER_TOKEN, { signal: abortController.signal })
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        const data = await res.json()
        if (!mountedRef.current) return
        const nextInstanceId = typeof data.instance_id === 'string' && data.instance_id.length > 0
          ? data.instance_id
          : 'browser-dev'
        setBackend(prev => {
          if (prev.state === 'ready' && prev.instance_id === nextInstanceId) {
            return prev
          }
          clearApiSession()
          return {
            state: 'ready',
            message: 'GHOST backend connected',
            pid: null,
            instance_id: nextInstanceId,
            attempt: prev.attempt || 1,
            retry_allowed: false,
          }
        })
      } catch (error) {
        if (error instanceof DOMException && error.name === 'AbortError') return
        if (!mountedRef.current) return
        clearApiSession()
        setConfigState('loading')
        setModelInfo('Backend unavailable')
        setBackend({
          state: 'failed',
          message: 'Could not reach authenticated GHOST backend on 127.0.0.1:8000.',
          pid: null,
          instance_id: null,
          attempt: 1,
          retry_allowed: false,
        })
      }
    }

    void pollStatus()
    const timer = window.setInterval(() => { void pollStatus() }, POLL_INTERVAL_MS)
    return () => {
      mountedRef.current = false
      abortController.abort()
      window.clearInterval(timer)
      cancelPendingConfig()
      clearApiSession()
    }
  }, [cancelPendingConfig, clearApiSession])

  useEffect(() => {
    // Cancel any in-flight request or scheduled retry whenever backend state/instance changes
    // or the user explicitly retries configuration.
    cancelPendingConfig()
    clearApiSession()
    if (backend.state !== 'ready') return

    const runId = configRunIdRef.current
    const targetInstanceId = backend.instance_id
    const inTauri = isTauri()
    setConfigState('loading')
    setModelInfo('Loading model configuration')

    const resolveSession = async (): Promise<ApiSession> => {
      if (inTauri) {
        const session = await invoke<ApiSession>('backend_api_session')
        if (!session || typeof session.api_token !== 'string' || !session.api_token) {
          throw new Error('Backend API session unavailable')
        }
        if (targetInstanceId && session.instance_id !== targetInstanceId) {
          throw new Error('Backend instance mismatch while retrieving session')
        }
        return session
      }
      if (!DEV_BROWSER_TOKEN) {
        throw new Error('Browser development token not configured')
      }
      return {
        instance_id: targetInstanceId ?? 'browser-dev',
        api_token: DEV_BROWSER_TOKEN,
      }
    }

    const attemptLoad = async (retryIndex: number) => {
      if (!mountedRef.current || configRunIdRef.current !== runId) return
      const controller = new AbortController()
      configAbortRef.current = controller

      try {
        const session = await resolveSession()
        if (!mountedRef.current || configRunIdRef.current !== runId) return

        const response = await apiFetch('/config', session.api_token, { signal: controller.signal })
        if (!response.ok) throw new Error(`HTTP ${response.status}`)
        const c = await response.json()
        if (!mountedRef.current || configRunIdRef.current !== runId) return
        if (configAbortRef.current === controller) configAbortRef.current = null
        if (!c || typeof c.local_model !== 'string') {
          throw new Error('Malformed configuration response')
        }
        apiSessionRef.current = session
        setSessionInstanceId(session.instance_id)
        setModelInfo(`Local: ${c.local_model} · Cloud: ${c.cloud_configured ? c.cloud_model : 'not configured'}`)
        setConfigState('ready')
      } catch (error) {
        if (error instanceof DOMException && error.name === 'AbortError') return
        if (!mountedRef.current || configRunIdRef.current !== runId) return
        if (configAbortRef.current === controller) configAbortRef.current = null
        clearApiSession()

        if (retryIndex < CONFIG_RETRY_DELAYS_MS.length) {
          const delayMs = CONFIG_RETRY_DELAYS_MS[retryIndex]
          configTimerRef.current = window.setTimeout(() => {
            configTimerRef.current = null
            void attemptLoad(retryIndex + 1)
          }, delayMs)
          return
        }

        if (targetInstanceId === backend.instance_id) {
          setModelInfo('Model configuration unavailable')
          setConfigState('failed')
        }
      }
    }

    void attemptLoad(0)

    return () => {
      cancelPendingConfig()
      clearApiSession()
    }
  }, [backend.state, backend.instance_id, configReloadToken, cancelPendingConfig, clearApiSession])

  async function retryConnection() {
    if (!isTauri() || retrying || !backend.retry_allowed) return
    cancelPendingConfig()
    clearApiSession()
    setRetrying(true)
    try {
      const next = await invoke<BackendStatus>('retry_backend')
      if (!mountedRef.current) return
      setBackend(next)
      setConfigState('loading')
      setModelInfo('Loading model configuration')
    } catch (error) {
      if (!mountedRef.current) return
      setConfigState('loading')
      setModelInfo('Backend unavailable')
      setBackend(prev => ({
        ...prev,
        state: 'failed',
        message: error instanceof Error ? error.message : String(error),
        retry_allowed: true,
      }))
    } finally {
      if (mountedRef.current) setRetrying(false)
    }
  }

  function retryConfiguration() {
    if (backend.state !== 'ready' || configState !== 'failed') return
    // Retry session + /api/config only; do not restart an already healthy backend.
    setConfigReloadToken(token => token + 1)
  }

  const activeSession = apiSessionRef.current
  const sessionValid =
    activeSession !== null
    && sessionInstanceId !== null
    && activeSession.instance_id === sessionInstanceId
    && (!backend.instance_id || activeSession.instance_id === backend.instance_id)

  const chatEnabled = backend.state === 'ready' && configState === 'ready' && sessionValid
  const showConfigBanner = backend.state === 'ready' && configState !== 'ready'
  const showBackendBanner = backend.state !== 'ready'

  const statusLabel = backend.state !== 'ready'
    ? STATE_LABELS[backend.state]
    : configState === 'ready' && sessionValid
      ? STATE_LABELS.ready
      : configState === 'failed'
        ? 'Configuration unavailable'
        : 'Checking configuration…'

  const statusClass = backend.state !== 'ready'
    ? backend.state
    : configState === 'ready' && sessionValid
      ? 'ready'
      : configState === 'failed'
        ? 'failed'
        : 'starting'

  async function send() {
    const value = text.trim()
    const session = apiSessionRef.current
    if (!value || busy || !chatEnabled || !session) return
    if (backend.instance_id && session.instance_id !== backend.instance_id) return
    setMessages(old => [...old, { role: 'user', content: value }])
    setText(''); setBusy(true)
    try {
      const response = await apiFetch('/chat', session.api_token, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: value, conversation_id: conversationId, provider }),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Request failed')
      setConversationId(data.conversation_id)
      setMessages(old => [...old, { role: 'assistant', content: data.response }])
    } catch (error) {
      setMessages(old => [...old, { role: 'assistant', content: `I couldn't complete that request: ${error instanceof Error ? error.message : 'Unknown error'}` }])
    } finally { setBusy(false) }
  }

  const composerPlaceholder = chatEnabled
    ? 'Message GHOST…'
    : backend.state === 'starting'
      ? 'Connecting to GHOST Engine…'
      : backend.state === 'failed'
        ? 'Backend unavailable — retry connection to continue'
        : backend.state === 'stopping'
          ? 'Shutting down…'
          : backend.state === 'stopped'
            ? 'Backend stopped'
            : configState === 'failed'
              ? 'Model configuration unavailable — retry configuration to continue'
              : 'Waiting for model configuration…'

  return <main className="shell">
    <aside className="sidebar">
      <div className="brand"><div className="brandmark"><AudioWaveform size={22}/></div><div><b>GHOST</b><small>INTELLIGENCE SYSTEM</small></div></div>
      <div className="navlabel">WORKSPACE</div>
      <div className="nav active"><MessageSquare size={17}/> Assistant</div>
      <div className="nav"><BrainCircuit size={17}/> Memory <span>SOON</span></div>
      <div className="nav"><Activity size={17}/> Automations <span>SOON</span></div>
      <div className="nav"><Cpu size={17}/> System monitor <span>SOON</span></div>
      <div className="nav"><Globe2 size={17}/> Intelligence <span>SOON</span></div>
      <div className="navlabel lower">SYSTEM</div>
      <div className="nav"><Settings2 size={17}/> Settings</div>
      <div className="sidefoot"><ShieldCheck size={16}/> Permission-aware desktop assistant</div>
    </aside>
    <section className="main">
      <header>
        <div><div className="eyebrow">PERSONAL INTELLIGENCE / CONSOLE</div><h1>Good day.</h1><p>Your assistant is ready when you are.</p></div>
        <div className={`status ${statusClass}`} role="status" aria-live="polite"><i/> {statusLabel}</div>
      </header>
      <section className="hero">
        <div className="orb"><div className="orbcore"><AudioWaveform size={48}/></div></div>
        <div className="heroCopy"><div className="eyebrow">GHOST CORE · DESKTOP EDITION</div><h2>Intelligence, at your command.</h2><p>Cloud and local model connectivity, unified through one assistant interface.</p><div className="chips"><span><Sparkles size={13}/> Hybrid AI</span><span><ShieldCheck size={13}/> Local-first</span></div></div>
      </section>
      <section className="chat">
        <div className="chathead"><div><b>Conversation</b><small>{modelInfo}</small></div><select value={provider} disabled={!chatEnabled} aria-label="AI provider" onChange={e => setProvider(e.target.value as 'local'|'cloud')}><option value="local">Local model</option><option value="cloud">Cloud model</option></select></div>
        {showBackendBanner && (
          <div className={`backendBanner ${backend.state}`} role="alert">
            <span>{backend.message}</span>
            {isTauri() && (backend.state === 'failed' || backend.state === 'stopped') && backend.retry_allowed && (
              <button
                type="button"
                className="retryBtn"
                onClick={() => { void retryConnection() }}
                disabled={retrying}
                aria-label="Retry backend connection"
              >
                <RefreshCw size={13}/> {retrying ? 'Retrying…' : 'Retry connection'}
              </button>
            )}
          </div>
        )}
        {showConfigBanner && (
          <div className={`backendBanner ${configState === 'failed' ? 'failed' : 'starting'}`} role="alert">
            <span>{configState === 'failed' ? 'Model configuration unavailable' : 'Loading model configuration…'}</span>
            {configState === 'failed' && (
              <button
                type="button"
                className="retryBtn"
                onClick={retryConfiguration}
                aria-label="Retry loading model configuration"
              >
                <RefreshCw size={13}/> Retry configuration
              </button>
            )}
          </div>
        )}
        <div className="messages">{messages.map((m,i)=><div className={`message ${m.role}`} key={i}><div className="avatar">{m.role==='assistant'?'G':'YOU'}</div><div><small>{m.role==='assistant'?'GHOST':'YOU'}</small><p>{m.content}</p></div></div>)}{busy && <div className="thinking">GHOST is thinking…</div>}</div>
        <form className="composer" onSubmit={e => { e.preventDefault(); void send() }}><input value={text} disabled={!chatEnabled} onChange={e=>setText(e.target.value)} placeholder={composerPlaceholder} aria-label="Message GHOST"/><button type="submit" disabled={!chatEnabled || busy || !text.trim()} aria-label="Send message"><Send size={18}/></button></form>
      </section>
      <footer><Mic size={14}/> Voice and wake-word services are being added in the next milestone <span>·</span> {modelInfo}</footer>
    </section>
  </main>
}
