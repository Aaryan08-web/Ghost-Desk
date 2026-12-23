import { useCallback, useEffect, useRef, useState } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import {
  Activity,
  AudioWaveform,
  BrainCircuit,
  Check,
  Cpu,
  FolderOpen,
  Globe2,
  MessageSquare,
  Mic,
  Pencil,
  Plus,
  RefreshCw,
  Send,
  Settings2,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
  X,
} from 'lucide-react'
import { ApprovalsView, type EmergencyStopState } from './ApprovalsView'
import { AuditView } from './AuditView'
import { MarkdownMessage } from './MarkdownMessage'
import { MemoryView } from './MemoryView'
import { SettingsView, type SettingsSnapshot } from './SettingsView'
import { WorkspaceView } from './WorkspaceView'
import { parseSseStream } from './streaming'

const API = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000/api'
// Dev-only browser fallback token. Statically eliminated in production builds.
const DEV_BROWSER_TOKEN = import.meta.env.DEV ? (import.meta.env.VITE_DEV_API_TOKEN as string | undefined) : undefined
const POLL_INTERVAL_MS = 850
const CONFIG_RETRY_DELAYS_MS = [500, 1000, 2000]
const MAX_CONVERSATION_TITLE_LENGTH = 80

type Message = {
  id?: string
  role: 'user' | 'assistant'
  content: string
  status?: 'streaming' | 'stopped' | 'error'
}
type ConversationSummary = {
  id: string
  title: string
  created_at: string
  updated_at: string
}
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

const WELCOME_MESSAGE: Message = {
  role: 'assistant',
  content: 'Good day. GHOST desktop is online. Choose a model and start a conversation.',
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
  const [messages, setMessages] = useState<Message[]>([WELCOME_MESSAGE])
  const [activeView, setActiveView] = useState<'assistant' | 'workspace' | 'memory' | 'approvals' | 'audit' | 'settings'>('assistant')
  const [text, setText] = useState('')
  const [provider, setProvider] = useState<'local' | 'cloud'>('local')
  const [conversationId, setConversationId] = useState<string>()
  const [conversations, setConversations] = useState<ConversationSummary[]>([])
  const [conversationsLoading, setConversationsLoading] = useState(false)
  const [loadingConversationId, setLoadingConversationId] = useState<string | null>(null)
  const [conversationError, setConversationError] = useState<string | null>(null)
  const [editingConversationId, setEditingConversationId] = useState<string | null>(null)
  const [editingTitle, setEditingTitle] = useState('')
  const [deletingConversationId, setDeletingConversationId] = useState<string | null>(null)
  const [conversationActionBusy, setConversationActionBusy] = useState(false)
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
  const [emergencyStop, setEmergencyStop] = useState<EmergencyStopState | null>(null)
  const [emergencyStopError, setEmergencyStopError] = useState<string | null>(null)

  const mountedRef = useRef(true)
  const apiSessionRef = useRef<ApiSession | null>(null)
  const configRunIdRef = useRef(0)
  const configAbortRef = useRef<AbortController | null>(null)
  const configTimerRef = useRef<number | null>(null)
  const listAbortRef = useRef<AbortController | null>(null)
  const selectAbortRef = useRef<AbortController | null>(null)
  const selectRequestIdRef = useRef(0)
  const activeConversationIdRef = useRef<string | undefined>(undefined)
  const chatAbortRef = useRef<AbortController | null>(null)
  const chatRequestIdRef = useRef(0)

  useEffect(() => {
    activeConversationIdRef.current = conversationId
  }, [conversationId])

  const clearApiSession = useCallback(() => {
    apiSessionRef.current = null
    setSessionInstanceId(null)
  }, [])

  const cancelGeneration = useCallback((markStopped = true) => {
    chatRequestIdRef.current += 1
    if (chatAbortRef.current !== null) {
      chatAbortRef.current.abort()
      chatAbortRef.current = null
    }
    if (markStopped) {
      setMessages(prev =>
        prev.map(msg => (msg.status === 'streaming' ? { ...msg, status: 'stopped' } : msg)),
      )
    }
    setBusy(false)
  }, [])

  const cancelPendingConversations = useCallback(() => {
    selectRequestIdRef.current += 1
    if (listAbortRef.current !== null) {
      listAbortRef.current.abort()
      listAbortRef.current = null
    }
    if (selectAbortRef.current !== null) {
      selectAbortRef.current.abort()
      selectAbortRef.current = null
    }
    setLoadingConversationId(null)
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

  const getValidSession = useCallback((): ApiSession | null => {
    const session = apiSessionRef.current
    if (!session) return null
    if (backend.instance_id && session.instance_id !== backend.instance_id) return null
    return session
  }, [backend.instance_id])

  const loadConversations = useCallback(async (session: ApiSession) => {
    if (listAbortRef.current !== null) {
      listAbortRef.current.abort()
    }
    const controller = new AbortController()
    listAbortRef.current = controller
    setConversationsLoading(true)

    try {
      const response = await apiFetch('/conversations', session.api_token, {
        signal: controller.signal,
      })
      if (!response.ok) {
        const errData = await response.json().catch(() => null)
        throw new Error(errData?.detail || `HTTP ${response.status}`)
      }
      const data = (await response.json()) as ConversationSummary[]
      if (!mountedRef.current || listAbortRef.current !== controller) return
      if (apiSessionRef.current?.instance_id !== session.instance_id) return
      setConversations(Array.isArray(data) ? data : [])
      setConversationError(null)
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') return
      if (!mountedRef.current || listAbortRef.current !== controller) return
      setConversationError(
        `Could not load conversations: ${error instanceof Error ? error.message : 'Unknown error'}`,
      )
    } finally {
      if (listAbortRef.current === controller) {
        listAbortRef.current = null
        if (mountedRef.current) setConversationsLoading(false)
      }
    }
  }, [])

  const selectConversation = useCallback(async (targetId: string) => {
    const session = getValidSession()
    if (!session) {
      setConversationError('Backend session unavailable. Please wait for reconnection.')
      return
    }

    if (selectAbortRef.current !== null) {
      selectAbortRef.current.abort()
    }
    const controller = new AbortController()
    selectAbortRef.current = controller
    const requestId = ++selectRequestIdRef.current

    setEditingConversationId(null)
    setDeletingConversationId(null)
    setConversationError(null)
    setLoadingConversationId(targetId)

    try {
      const response = await apiFetch(`/conversations/${encodeURIComponent(targetId)}`, session.api_token, {
        signal: controller.signal,
      })
      if (!response.ok) {
        const errData = await response.json().catch(() => null)
        throw new Error(errData?.detail || `HTTP ${response.status}`)
      }
      const data = await response.json()
      if (!mountedRef.current || selectRequestIdRef.current !== requestId) return
      if (apiSessionRef.current?.instance_id !== session.instance_id) return

      const loadedMessages: Message[] = Array.isArray(data?.messages)
        ? data.messages.map((m: { role: 'user' | 'assistant'; content: string }) => ({
            role: m.role,
            content: m.content,
          }))
        : []
      setConversationId(targetId)
      setMessages(loadedMessages.length > 0 ? loadedMessages : [WELCOME_MESSAGE])
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') return
      if (!mountedRef.current || selectRequestIdRef.current !== requestId) return
      setConversationError(
        `Could not open conversation: ${error instanceof Error ? error.message : 'Unknown error'}`,
      )
    } finally {
      if (selectAbortRef.current === controller) {
        selectAbortRef.current = null
      }
      if (mountedRef.current && selectRequestIdRef.current === requestId) {
        setLoadingConversationId(null)
      }
    }
  }, [getValidSession])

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
      cancelPendingConversations()
      cancelGeneration(false)
      clearApiSession()
    }
  }, [cancelPendingConfig, cancelPendingConversations, cancelGeneration, clearApiSession])

  useEffect(() => {
    // Cancel any in-flight request or scheduled retry whenever backend state/instance changes
    // or the user explicitly retries configuration.
    cancelPendingConfig()
    cancelPendingConversations()
    cancelGeneration(true)
    clearApiSession()
    setEditingConversationId(null)
    setDeletingConversationId(null)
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
      cancelPendingConversations()
      cancelGeneration(false)
      clearApiSession()
    }
  }, [backend.state, backend.instance_id, configReloadToken, cancelPendingConfig, cancelPendingConversations, cancelGeneration, clearApiSession])

  async function retryConnection() {
    if (!isTauri() || retrying || !backend.retry_allowed) return
    cancelPendingConfig()
    cancelPendingConversations()
    cancelGeneration(true)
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

  useEffect(() => {
    if (!chatEnabled) return
    const session = apiSessionRef.current
    if (!session) return
    void loadConversations(session)
  }, [chatEnabled, sessionInstanceId, loadConversations])

  async function handleNewChat() {
    const session = getValidSession()
    if (!chatEnabled || !session || conversationActionBusy || busy) return

    cancelPendingConversations()
    setEditingConversationId(null)
    setDeletingConversationId(null)
    setConversationError(null)
    setConversationActionBusy(true)

    try {
      const response = await apiFetch('/conversations', session.api_token, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      })
      const data = await response.json().catch(() => null)
      if (!response.ok) throw new Error(data?.detail || `HTTP ${response.status}`)
      if (!mountedRef.current || apiSessionRef.current?.instance_id !== session.instance_id) return

      const created = data as ConversationSummary
      setConversations(prev => [created, ...prev.filter(item => item.id !== created.id)])
      setConversationId(created.id)
      setMessages([WELCOME_MESSAGE])
      setText('')
    } catch (error) {
      if (!mountedRef.current) return
      setConversationError(
        `Could not create conversation: ${error instanceof Error ? error.message : 'Unknown error'}`,
      )
    } finally {
      if (mountedRef.current) setConversationActionBusy(false)
    }
  }

  function startRename(conv: ConversationSummary) {
    setDeletingConversationId(null)
    setConversationError(null)
    setEditingConversationId(conv.id)
    setEditingTitle(conv.title)
  }

  function cancelRename() {
    setEditingConversationId(null)
    setEditingTitle('')
  }

  async function submitRename(convId: string) {
    const session = getValidSession()
    if (!session || conversationActionBusy) return

    const normalized = editingTitle.replace(/\s+/g, ' ').trim()
    if (!normalized) {
      setConversationError('Conversation title cannot be empty.')
      return
    }
    if (normalized.length > MAX_CONVERSATION_TITLE_LENGTH) {
      setConversationError(`Conversation title must be at most ${MAX_CONVERSATION_TITLE_LENGTH} characters.`)
      return
    }

    setConversationActionBusy(true)
    setConversationError(null)
    try {
      const response = await apiFetch(`/conversations/${encodeURIComponent(convId)}`, session.api_token, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: normalized }),
      })
      const data = await response.json().catch(() => null)
      if (!response.ok) throw new Error(data?.detail || `HTTP ${response.status}`)
      if (!mountedRef.current || apiSessionRef.current?.instance_id !== session.instance_id) return

      const updated = data as ConversationSummary
      setConversations(prev => [updated, ...prev.filter(item => item.id !== updated.id)])
      setEditingConversationId(null)
      setEditingTitle('')
    } catch (error) {
      if (!mountedRef.current) return
      setConversationError(
        `Could not rename conversation: ${error instanceof Error ? error.message : 'Unknown error'}`,
      )
    } finally {
      if (mountedRef.current) setConversationActionBusy(false)
    }
  }

  function requestDelete(convId: string) {
    if (busy && activeConversationIdRef.current === convId) {
      setConversationError('Wait for the current response before deleting this conversation.')
      return
    }
    setEditingConversationId(null)
    setConversationError(null)
    setDeletingConversationId(convId)
  }

  async function confirmDelete(convId: string) {
    const session = getValidSession()
    if (!session || conversationActionBusy) return
    if (busy && activeConversationIdRef.current === convId) {
      setConversationError('Wait for the current response before deleting this conversation.')
      return
    }

    setConversationActionBusy(true)
    setConversationError(null)
    try {
      const response = await apiFetch(`/conversations/${encodeURIComponent(convId)}`, session.api_token, {
        method: 'DELETE',
      })
      const data = await response.json().catch(() => null)
      if (!response.ok) throw new Error(data?.detail || `HTTP ${response.status}`)
      if (!mountedRef.current || apiSessionRef.current?.instance_id !== session.instance_id) return

      const remaining = conversations.filter(item => item.id !== convId)
      setConversations(remaining)
      setDeletingConversationId(null)

      if (activeConversationIdRef.current === convId) {
        cancelPendingConversations()
        if (remaining.length > 0) {
          void selectConversation(remaining[0].id)
        } else {
          setConversationId(undefined)
          setMessages([WELCOME_MESSAGE])
        }
      }
    } catch (error) {
      if (!mountedRef.current) return
      setConversationError(
        `Could not delete conversation: ${error instanceof Error ? error.message : 'Unknown error'}`,
      )
    } finally {
      if (mountedRef.current) setConversationActionBusy(false)
    }
  }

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
    const session = getValidSession()
    if (!value || busy || !chatEnabled || !session) return

    const requestId = ++chatRequestIdRef.current
    const assistantMsgId = `assistant-${requestId}-${Date.now()}`
    const targetConversationId = activeConversationIdRef.current
    const controller = new AbortController()
    chatAbortRef.current = controller

    setMessages(old => [
      ...old,
      { id: `user-${requestId}-${Date.now()}`, role: 'user', content: value },
      { id: assistantMsgId, role: 'assistant', content: '', status: 'streaming' },
    ])
    setText('')
    setBusy(true)

    const updateAssistant = (updater: (msg: Message) => Message) => {
      setMessages(prev => prev.map(msg => (msg.id === assistantMsgId ? updater(msg) : msg)))
    }

    let sawTerminalEvent = false
    try {
      const response = await apiFetch('/chat/stream', session.api_token, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: value, conversation_id: targetConversationId, provider }),
        signal: controller.signal,
      })

      if (!response.ok) {
        const data = await response.json().catch(() => null)
        throw new Error(data?.detail || `HTTP ${response.status}`)
      }
      if (!response.body) {
        throw new Error('Streaming response body unavailable.')
      }

      await parseSseStream(response.body, ev => {
        if (!mountedRef.current || chatRequestIdRef.current !== requestId) return
        if (apiSessionRef.current?.instance_id !== session.instance_id) return

        if (ev.event === 'start') {
          setConversationId(ev.data.conversation_id)
        } else if (ev.event === 'delta') {
          updateAssistant(msg => ({ ...msg, content: msg.content + ev.data.text }))
        } else if (ev.event === 'done') {
          sawTerminalEvent = true
          setConversationId(ev.data.conversation_id)
          updateAssistant(msg => ({
            ...msg,
            content: msg.content || 'No response text was returned by the model.',
            status: undefined,
          }))
          void loadConversations(session)
        } else if (ev.event === 'error') {
          sawTerminalEvent = true
          updateAssistant(msg => ({
            ...msg,
            content: msg.content
              ? `${msg.content}\n\n_Error: ${ev.data.message}_`
              : `I couldn't complete that request: ${ev.data.message}`,
            status: 'error',
          }))
        }
      })

      if (mountedRef.current && chatRequestIdRef.current === requestId && !sawTerminalEvent) {
        updateAssistant(msg => ({ ...msg, status: 'stopped' }))
      }
    } catch (error) {
      if (!mountedRef.current || chatRequestIdRef.current !== requestId) return
      if (error instanceof DOMException && error.name === 'AbortError') {
        updateAssistant(msg => ({ ...msg, status: 'stopped' }))
        return
      }
      const message = error instanceof Error ? error.message : 'Unknown error'
      updateAssistant(msg => ({
        ...msg,
        content: msg.content
          ? `${msg.content}\n\n_Error: ${message}_`
          : `I couldn't complete that request: ${message}`,
        status: 'error',
      }))
    } finally {
      if (chatAbortRef.current === controller) {
        chatAbortRef.current = null
      }
      if (mountedRef.current && chatRequestIdRef.current === requestId) {
        setBusy(false)
      }
    }
  }

  function handleSettingsUpdated(snapshot: SettingsSnapshot) {
    setModelInfo(
      `Local: ${snapshot.ollama_model} · Cloud: ${snapshot.cloud_configured ? snapshot.openai_model : 'not configured'}`,
    )
    if (!busy) {
      setProvider(snapshot.default_provider)
    }
  }

  const activeConversationTitle =
    conversations.find(c => c.id === conversationId)?.title || 'Conversation'

  const refreshEmergencyStop = useCallback(async () => {
    const session = getValidSession()
    if (!session) return
    try {
      const resp = await apiFetch('/safety/emergency-stop', session.api_token)
      const body = await resp.json().catch(() => null)
      if (!resp.ok) {
        throw new Error(body?.detail?.message || body?.detail || `HTTP ${resp.status}`)
      }
      if (!mountedRef.current) return
      setEmergencyStop(body as EmergencyStopState)
      setEmergencyStopError(null)
    } catch (error) {
      if (!mountedRef.current) return
      setEmergencyStopError(
        `Could not read emergency-stop status: ${error instanceof Error ? error.message : 'Unknown error'}`,
      )
    }
  }, [getValidSession])

  useEffect(() => {
    if (backend.state === 'ready' && sessionInstanceId) {
      void refreshEmergencyStop()
    }
  }, [backend.state, sessionInstanceId, activeView, refreshEmergencyStop])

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
      <button
        type="button"
        className={`nav navBtn${activeView === 'assistant' ? ' active' : ''}`}
        onClick={() => setActiveView('assistant')}
        aria-current={activeView === 'assistant' ? 'page' : undefined}
      >
        <MessageSquare size={17}/> Assistant
      </button>
      <button
        type="button"
        className={`nav navBtn${activeView === 'workspace' ? ' active' : ''}`}
        onClick={() => setActiveView('workspace')}
        aria-current={activeView === 'workspace' ? 'page' : undefined}
      >
        <FolderOpen size={17}/> Workspace
      </button>
      <button
        type="button"
        className={`nav navBtn${activeView === 'memory' ? ' active' : ''}`}
        onClick={() => setActiveView('memory')}
        aria-current={activeView === 'memory' ? 'page' : undefined}
      >
        <BrainCircuit size={17}/> Memory
      </button>
      <button
        type="button"
        className={`nav navBtn${activeView === 'approvals' ? ' active' : ''}`}
        onClick={() => setActiveView('approvals')}
        aria-current={activeView === 'approvals' ? 'page' : undefined}
      >
        <ShieldCheck size={17}/> Approvals
      </button>
      <button
        type="button"
        className={`nav navBtn${activeView === 'audit' ? ' active' : ''}`}
        onClick={() => setActiveView('audit')}
        aria-current={activeView === 'audit' ? 'page' : undefined}
      >
        <Activity size={17}/> Audit
      </button>
      <button
        type="button"
        className="newChatBtn"
        onClick={() => { void handleNewChat() }}
        disabled={!chatEnabled || conversationActionBusy || busy}
        aria-label="Start a new chat"
      >
        <Plus size={15}/> New Chat
      </button>

      <div className="convSection">
        <div className="navlabel convHeader">
          <span>CONVERSATIONS</span>
          {conversationsLoading && <span className="convMeta">…</span>}
        </div>
        {conversationError && (
          <div className="convError" role="alert">
            <span>{conversationError}</span>
            <button
              type="button"
              className="convIconBtn"
              onClick={() => setConversationError(null)}
              aria-label="Dismiss conversation error"
            >
              <X size={12}/>
            </button>
          </div>
        )}
        <div className="convList" role="list" aria-label="Conversation history">
          {conversations.length === 0 && !conversationsLoading && (
            <div className="convEmpty">
              {chatEnabled ? 'No saved conversations yet.' : 'Connect to load history.'}
            </div>
          )}
          {conversations.map(conv => {
            const isActive = conv.id === conversationId
            const isEditing = editingConversationId === conv.id
            const isDeleting = deletingConversationId === conv.id
            const isSendingThis = busy && isActive
            return (
              <div
                key={conv.id}
                role="listitem"
                className={`convItem${isActive ? ' active' : ''}${isDeleting ? ' confirmDelete' : ''}`}
              >
                {isEditing ? (
                  <form
                    className="convEditForm"
                    onSubmit={e => {
                      e.preventDefault()
                      void submitRename(conv.id)
                    }}
                  >
                    <input
                      className="convEditInput"
                      value={editingTitle}
                      maxLength={MAX_CONVERSATION_TITLE_LENGTH}
                      onChange={e => setEditingTitle(e.target.value)}
                      onKeyDown={e => {
                        if (e.key === 'Escape') cancelRename()
                      }}
                      aria-label="Conversation title"
                      autoFocus
                    />
                    <button
                      type="submit"
                      className="convIconBtn"
                      disabled={conversationActionBusy}
                      aria-label="Save conversation title"
                    >
                      <Check size={13}/>
                    </button>
                    <button
                      type="button"
                      className="convIconBtn"
                      onClick={cancelRename}
                      disabled={conversationActionBusy}
                      aria-label="Cancel rename"
                    >
                      <X size={13}/>
                    </button>
                  </form>
                ) : isDeleting ? (
                  <div className="convDeleteConfirm">
                    <span>Delete chat?</span>
                    <div className="convActions alwaysVisible">
                      <button
                        type="button"
                        className="convDeleteBtn"
                        onClick={() => { void confirmDelete(conv.id) }}
                        disabled={conversationActionBusy || isSendingThis}
                        aria-label={`Confirm delete ${conv.title}`}
                      >
                        Delete
                      </button>
                      <button
                        type="button"
                        className="convCancelBtn"
                        onClick={() => setDeletingConversationId(null)}
                        disabled={conversationActionBusy}
                        aria-label="Cancel delete"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <button
                      type="button"
                      className="convSelectBtn"
                      onClick={() => { void selectConversation(conv.id) }}
                      disabled={!chatEnabled || busy}
                      title={conv.title}
                      aria-current={isActive ? 'true' : undefined}
                    >
                      <span className="convTitle">{conv.title}</span>
                      {loadingConversationId === conv.id && <span className="convMeta">…</span>}
                    </button>
                    <div className="convActions">
                      <button
                        type="button"
                        className="convIconBtn"
                        onClick={() => startRename(conv)}
                        disabled={!chatEnabled || conversationActionBusy}
                        aria-label={`Rename ${conv.title}`}
                        title="Rename"
                      >
                        <Pencil size={12}/>
                      </button>
                      <button
                        type="button"
                        className="convIconBtn danger"
                        onClick={() => requestDelete(conv.id)}
                        disabled={!chatEnabled || conversationActionBusy || isSendingThis}
                        aria-label={`Delete ${conv.title}`}
                        title={isSendingThis ? 'Cannot delete while sending' : 'Delete'}
                      >
                        <Trash2 size={12}/>
                      </button>
                    </div>
                  </>
                )}
              </div>
            )
          })}
        </div>
      </div>

      <div className="navlabel lower">MODULES</div>
      <div className="nav"><BrainCircuit size={17}/> Memory <span>SOON</span></div>
      <div className="nav"><Activity size={17}/> Automations <span>SOON</span></div>
      <div className="nav"><Cpu size={17}/> System monitor <span>SOON</span></div>
      <div className="nav"><Globe2 size={17}/> Intelligence <span>SOON</span></div>
      <button
        type="button"
        className={`nav navBtn${activeView === 'settings' ? ' active' : ''}`}
        onClick={() => setActiveView('settings')}
        aria-current={activeView === 'settings' ? 'page' : undefined}
      >
        <Settings2 size={17}/> Settings
      </button>
      <div className="sidefoot"><ShieldCheck size={16}/> Permission-aware desktop assistant</div>
    </aside>
    <section className="main">
      <header>
        <div><div className="eyebrow">PERSONAL INTELLIGENCE / CONSOLE</div><h1>Good day.</h1><p>Your assistant is ready when you are.</p></div>
        <div className={`status ${statusClass}`} role="status" aria-live="polite"><i/> {statusLabel}</div>
      </header>
      {emergencyStop?.active && (
        <div className="backendBanner failed" role="alert">
          <span>
            Emergency stop ACTIVE{emergencyStop.activated_at ? ` since ${new Date(emergencyStop.activated_at).toLocaleString()}` : ''}. Tool approvals are blocked; ordinary chat, settings, and audit remain available.
          </span>
          <button
            type="button"
            className="retryBtn"
            onClick={() => setActiveView('approvals')}
          >
            Manage Safety
          </button>
        </div>
      )}
      {activeView === 'settings' ? (
        <SettingsView
          apiToken={getValidSession()?.api_token ?? null}
          apiFetch={apiFetch}
          backend={backend}
          configState={configState}
          modelInfo={modelInfo}
          onSettingsUpdated={handleSettingsUpdated}
          onRetryConnection={() => { void retryConnection() }}
          onRetryConfiguration={retryConfiguration}
        />
      ) : activeView === 'workspace' ? (
        <WorkspaceView
          apiToken={getValidSession()?.api_token ?? null}
          apiFetch={apiFetch}
          onOpenApprovals={() => setActiveView('approvals')}
        />
      ) : activeView === 'memory' ? (
        <MemoryView
          apiToken={getValidSession()?.api_token ?? null}
          apiFetch={apiFetch}
        />
      ) : activeView === 'approvals' ? (
        <ApprovalsView
          apiToken={getValidSession()?.api_token ?? null}
          apiFetch={apiFetch}
          emergencyStop={emergencyStop}
          emergencyStopError={emergencyStopError}
          onRefreshEmergencyStop={refreshEmergencyStop}
        />
      ) : activeView === 'audit' ? (
        <AuditView
          apiToken={getValidSession()?.api_token ?? null}
          apiFetch={apiFetch}
        />
      ) : (
      <>
      <section className="hero">
        <div className="orb"><div className="orbcore"><AudioWaveform size={48}/></div></div>
        <div className="heroCopy"><div className="eyebrow">GHOST CORE · DESKTOP EDITION</div><h2>Intelligence, at your command.</h2><p>Cloud and local model connectivity, unified through one assistant interface.</p><div className="chips"><span><Sparkles size={13}/> Hybrid AI</span><span><ShieldCheck size={13}/> Local-first</span></div></div>
      </section>
      <section className="chat">
        <div className="chathead"><div><b>{activeConversationTitle}</b><small>{modelInfo}</small></div><select value={provider} disabled={!chatEnabled} aria-label="AI provider" onChange={e => setProvider(e.target.value as 'local'|'cloud')}><option value="local">Local model</option><option value="cloud">Cloud model</option></select></div>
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
        <div className="messages">
          {messages.map((m, i) => (
            <div className={`message ${m.role}`} key={m.id || i}>
              <div className="avatar">{m.role === 'assistant' ? 'G' : 'YOU'}</div>
              <div className="messageBody">
                <small className="messageMeta">
                  <span>{m.role === 'assistant' ? 'GHOST' : 'YOU'}</span>
                  {m.status === 'streaming' && <span className="msgBadge streaming">Streaming…</span>}
                  {m.status === 'stopped' && <span className="msgBadge stopped">Generation stopped</span>}
                  {m.status === 'error' && <span className="msgBadge error">Error</span>}
                </small>
                {m.content ? (
                  <MarkdownMessage content={m.content} />
                ) : m.status === 'streaming' ? (
                  <p className="thinkingInline">Thinking…</p>
                ) : (
                  <p className="thinkingInline">Generation stopped before any text arrived.</p>
                )}
              </div>
            </div>
          ))}
        </div>
        <form className="composer" onSubmit={e => { e.preventDefault(); if (!busy) void send() }}>
          <input value={text} disabled={!chatEnabled} onChange={e => setText(e.target.value)} placeholder={composerPlaceholder} aria-label="Message GHOST"/>
          {busy ? (
            <button
              type="button"
              className="cancelBtn"
              onClick={() => cancelGeneration(true)}
              aria-label="Cancel generation"
              title="Cancel generation"
            >
              <Square size={14}/>
            </button>
          ) : (
            <button type="submit" disabled={!chatEnabled || !text.trim()} aria-label="Send message">
              <Send size={18}/>
            </button>
          )}
        </form>
      </section>
      </>
      )}
      <footer><Mic size={14}/> Voice and wake-word services are being added in the next milestone <span>·</span> {modelInfo}</footer>
    </section>
  </main>
}
