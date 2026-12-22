import { useCallback, useEffect, useState } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import {
  Activity,
  CheckCircle2,
  Cloud,
  Cpu,
  Info,
  KeyRound,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  XCircle,
} from 'lucide-react'

type SettingsSection = 'general' | 'providers' | 'local' | 'cloud' | 'diagnostics' | 'about'

export type SettingsSnapshot = {
  default_provider: 'local' | 'cloud'
  ollama_base_url: string
  ollama_model: string
  ollama_num_ctx: number
  ollama_keep_alive: string
  openai_base_url: string
  openai_model: string
  cloud_configured: boolean
  cloud_key_source: 'none' | 'credential_manager' | 'env'
  credential_storage_available: boolean
  available_providers: string[]
  defaults: {
    default_provider: 'local' | 'cloud'
    ollama_base_url: string
    ollama_model: string
    ollama_num_ctx: number
    ollama_keep_alive: string
    openai_base_url: string
    openai_model: string
  }
}

type ProviderTestResult = {
  ok: boolean
  provider: 'local' | 'cloud'
  status: string
  message: string
  models: string[]
  model_available: boolean
}

type RuntimeDiagnostics = {
  timestamp: string
  host: {
    platform: string
    platform_release: string | null
    architecture: string | null
    cpu: {
      name: string | null
      physical_cores: number | null
      logical_cores: number | null
      utilization_percent: number | null
    }
    memory: {
      total_bytes: number | null
      available_bytes: number | null
      used_bytes: number | null
      percent: number | null
    }
  }
  process: {
    pid: number
    memory_rss_bytes: number | null
    memory_percent: number | null
    cpu_percent: number | null
  }
  gpu: {
    available: boolean
    source: string
    status: string
    message: string | null
    devices: Array<{
      name: string
      vram_total_bytes: number | null
      vram_used_bytes: number | null
      vram_free_bytes: number | null
      utilization_percent: number | null
      temperature_c: number | null
    }>
  }
  ollama: {
    available: boolean
    base_url: string
    configured_model: string
    configured_num_ctx?: number | null
    configured_keep_alive?: string | null
    status: string
    message: string | null
    version: string | null
    installed_models: Array<{
      name: string
      size_bytes: number | null
      family: string | null
      parameter_size: string | null
      quantization_level: string | null
    }>
    running_models: Array<{
      name: string
      size_bytes: number | null
      size_vram_bytes: number | null
      expires_at: string | null
    }>
  }
}

function formatGiB(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—'
  return `${(bytes / (1024 ** 3)).toFixed(2)} GB`
}

type ModelAssessment = {
  timestamp: string
  status: string
  configured_model: string
  configured_num_ctx: number
  configured_keep_alive: string
  ollama_available: boolean
  ollama_status: string | null
  tags_status?: string | null
  ps_status?: string | null
  installed: boolean | null
  loaded: boolean | null
  total_ram_bytes: number | null
  available_ram_bytes: number | null
  ram_percent: number | null
  gpu_available: boolean
  gpu_name: string | null
  total_vram_bytes: number | null
  available_vram_bytes: number | null
  active_local_generations: number
  lifecycle_operation: string | null
  can_load: boolean
  can_unload: boolean
  recommendation: string
  warnings: string[]
}

type LifecycleResult = {
  ok: boolean
  status: string
  configured_model: string
  loaded: boolean | null
  message: string
}

type BackendDiag = {
  state: string
  message: string
  pid: number | null
  instance_id: string | null
  retry_allowed: boolean
}

type SettingsViewProps = {
  apiToken: string | null
  apiFetch: (path: string, token: string, init?: RequestInit) => Promise<Response>
  backend: BackendDiag
  configState: 'loading' | 'ready' | 'failed'
  modelInfo: string
  onSettingsUpdated: (snapshot: SettingsSnapshot) => void
  onRetryConnection: () => void
  onRetryConfiguration: () => void
}

const SECTIONS: { id: SettingsSection; label: string; icon: typeof SlidersHorizontal }[] = [
  { id: 'general', label: 'General', icon: SlidersHorizontal },
  { id: 'providers', label: 'AI Provider', icon: ShieldCheck },
  { id: 'local', label: 'Local Model', icon: Cpu },
  { id: 'cloud', label: 'Cloud Model', icon: Cloud },
  { id: 'diagnostics', label: 'Connection & Diagnostics', icon: Activity },
  { id: 'about', label: 'About GHOST', icon: Info },
]

export function SettingsView({
  apiToken,
  apiFetch,
  backend,
  configState,
  modelInfo,
  onSettingsUpdated,
  onRetryConnection,
  onRetryConfiguration,
}: SettingsViewProps) {
  const [section, setSection] = useState<SettingsSection>('general')
  const [snapshot, setSnapshot] = useState<SettingsSnapshot | null>(null)
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const [defaultProvider, setDefaultProvider] = useState<'local' | 'cloud'>('local')
  const [ollamaUrl, setOllamaUrl] = useState('http://127.0.0.1:11434')
  const [ollamaModel, setOllamaModel] = useState('qwen2.5:3b')
  const [ollamaNumCtx, setOllamaNumCtx] = useState<string>('4096')
  const [ollamaKeepAlive, setOllamaKeepAlive] = useState<string>('5m')
  const [openaiBaseUrl, setOpenaiBaseUrl] = useState('https://api.openai.com/v1')
  const [openaiModel, setOpenaiModel] = useState('gpt-4.1-mini')

  const [apiKeyInput, setApiKeyInput] = useState('')
  const [credBusy, setCredBusy] = useState(false)

  const [localTest, setLocalTest] = useState<ProviderTestResult | null>(null)
  const [localTesting, setLocalTesting] = useState(false)
  const [localModels, setLocalModels] = useState<string[]>([])

  const [cloudTest, setCloudTest] = useState<ProviderTestResult | null>(null)
  const [cloudTesting, setCloudTesting] = useState(false)

  const [diagnostics, setDiagnostics] = useState<RuntimeDiagnostics | null>(null)
  const [diagLoading, setDiagLoading] = useState(false)
  const [diagError, setDiagError] = useState<string | null>(null)

  const [assessment, setAssessment] = useState<ModelAssessment | null>(null)
  const [assessLoading, setAssessLoading] = useState(false)
  const [lifecycleBusy, setLifecycleBusy] = useState(false)
  const [lifecycleFeedback, setLifecycleFeedback] = useState<LifecycleResult | null>(null)
  const [confirmUnloadOpen, setConfirmUnloadOpen] = useState(false)

  const [appVersion, setAppVersion] = useState('0.1.0')

  const applySnapshot = useCallback((data: SettingsSnapshot) => {
    setSnapshot(data)
    setDefaultProvider(data.default_provider)
    setOllamaUrl(data.ollama_base_url)
    setOllamaModel(data.ollama_model)
    setOllamaNumCtx(String(data.ollama_num_ctx ?? 4096))
    setOllamaKeepAlive(data.ollama_keep_alive || '5m')
    setOpenaiBaseUrl(data.openai_base_url || 'https://api.openai.com/v1')
    setOpenaiModel(data.openai_model)
  }, [])

  const fetchSettings = useCallback(async () => {
    if (!apiToken) return
    setLoading(true)
    setError(null)
    try {
      const resp = await apiFetch('/settings', apiToken)
      const data = await resp.json().catch(() => null)
      if (!resp.ok) throw new Error(data?.detail || `HTTP ${resp.status}`)
      applySnapshot(data as SettingsSnapshot)
    } catch (err) {
      setError(`Could not load settings: ${err instanceof Error ? err.message : 'Unknown error'}`)
    } finally {
      setLoading(false)
    }
  }, [apiFetch, apiToken, applySnapshot])

  const fetchDiagnostics = useCallback(async () => {
    if (!apiToken) return
    setDiagLoading(true)
    setDiagError(null)
    try {
      const resp = await apiFetch('/runtime/diagnostics', apiToken)
      const data = await resp.json().catch(() => null)
      if (!resp.ok) throw new Error(data?.detail || `HTTP ${resp.status}`)
      setDiagnostics(data as RuntimeDiagnostics)
    } catch (err) {
      setDiagError(
        `Could not load runtime diagnostics: ${err instanceof Error ? err.message : 'Unknown error'}`,
      )
    } finally {
      setDiagLoading(false)
    }
  }, [apiFetch, apiToken])

  const fetchAssessment = useCallback(async () => {
    if (!apiToken) return
    setAssessLoading(true)
    try {
      const resp = await apiFetch('/runtime/models/assessment', apiToken)
      const data = await resp.json().catch(() => null)
      if (!resp.ok) throw new Error(data?.detail || data?.message || `HTTP ${resp.status}`)
      setAssessment(data as ModelAssessment)
    } catch (err) {
      setLifecycleFeedback({
        ok: false,
        status: 'error',
        configured_model: ollamaModel,
        loaded: false,
        message: `Could not assess resources: ${err instanceof Error ? err.message : 'Unknown error'}`,
      })
    } finally {
      setAssessLoading(false)
    }
  }, [apiFetch, apiToken, ollamaModel])

  async function handleLoadModel() {
    if (!apiToken || lifecycleBusy) return
    setLifecycleBusy(true)
    setLifecycleFeedback(null)
    setConfirmUnloadOpen(false)
    try {
      const resp = await apiFetch('/runtime/models/load', apiToken, { method: 'POST' })
      const data = await resp.json().catch(() => null)
      if (data && typeof data.message === 'string') {
        setLifecycleFeedback(data as LifecycleResult)
      } else {
        setLifecycleFeedback({
          ok: false,
          status: 'error',
          configured_model: ollamaModel,
          loaded: false,
          message: `Load request failed (HTTP ${resp.status}).`,
        })
      }
      await Promise.all([fetchAssessment(), fetchDiagnostics()])
    } catch (err) {
      setLifecycleFeedback({
        ok: false,
        status: 'error',
        configured_model: ollamaModel,
        loaded: false,
        message: err instanceof Error ? err.message : 'Load request failed.',
      })
    } finally {
      setLifecycleBusy(false)
    }
  }

  async function handleConfirmUnload() {
    if (!apiToken || lifecycleBusy) return
    setLifecycleBusy(true)
    setLifecycleFeedback(null)
    setConfirmUnloadOpen(false)
    try {
      const resp = await apiFetch('/runtime/models/unload', apiToken, { method: 'POST' })
      const data = await resp.json().catch(() => null)
      if (data && typeof data.message === 'string') {
        setLifecycleFeedback(data as LifecycleResult)
      } else {
        setLifecycleFeedback({
          ok: false,
          status: 'error',
          configured_model: ollamaModel,
          loaded: true,
          message: `Unload request failed (HTTP ${resp.status}).`,
        })
      }
      await Promise.all([fetchAssessment(), fetchDiagnostics()])
    } catch (err) {
      setLifecycleFeedback({
        ok: false,
        status: 'error',
        configured_model: ollamaModel,
        loaded: true,
        message: err instanceof Error ? err.message : 'Unload request failed.',
      })
    } finally {
      setLifecycleBusy(false)
    }
  }

  useEffect(() => {
    void fetchSettings()
  }, [fetchSettings])

  useEffect(() => {
    if (section === 'diagnostics' && apiToken && !diagnostics && !diagLoading) {
      void fetchDiagnostics()
    }
    if (section === 'diagnostics' && apiToken && !assessment && !assessLoading) {
      void fetchAssessment()
    }
  }, [section, apiToken, diagnostics, diagLoading, fetchDiagnostics, assessment, assessLoading, fetchAssessment])

  useEffect(() => {
    if (!isTauri()) return
    invoke<string>('app_version')
      .then(v => {
        if (v) setAppVersion(v)
      })
      .catch(() => {})
  }, [])

  async function handleSave() {
    if (!apiToken || saving) return
    const parsedNumCtx = Number(ollamaNumCtx)
    if (!Number.isInteger(parsedNumCtx) || parsedNumCtx < 512 || parsedNumCtx > 32768) {
      setError('Context Window (Tokens) must be an integer between 512 and 32768.')
      return
    }
    setSaving(true)
    setError(null)
    setNotice(null)
    try {
      const resp = await apiFetch('/settings', apiToken, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          default_provider: defaultProvider,
          ollama_base_url: ollamaUrl.trim(),
          ollama_model: ollamaModel.trim(),
          ollama_num_ctx: parsedNumCtx,
          ollama_keep_alive: ollamaKeepAlive.trim(),
          openai_base_url: openaiBaseUrl.trim(),
          openai_model: openaiModel.trim(),
        }),
      })
      const data = await resp.json().catch(() => null)
      if (!resp.ok) {
        const detail = Array.isArray(data?.detail)
          ? data.detail.map((d: { msg?: string }) => d.msg).filter(Boolean).join(' ')
          : data?.detail
        throw new Error(detail || `HTTP ${resp.status}`)
      }
      const next = data as SettingsSnapshot
      applySnapshot(next)
      onSettingsUpdated(next)
      setNotice('Settings saved and applied to future requests.')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save settings.')
    } finally {
      setSaving(false)
    }
  }

  function handleCancel() {
    if (!snapshot) return
    applySnapshot(snapshot)
    setError(null)
    setNotice('Reverted unsaved changes.')
  }

  async function handleReset() {
    if (!apiToken || saving) return
    setSaving(true)
    setError(null)
    setNotice(null)
    try {
      const resp = await apiFetch('/settings/reset', apiToken, { method: 'POST' })
      const data = await resp.json().catch(() => null)
      if (!resp.ok) throw new Error(data?.detail || `HTTP ${resp.status}`)
      const next = data as SettingsSnapshot
      applySnapshot(next)
      onSettingsUpdated(next)
      setNotice('Preferences restored to defaults. Stored cloud credentials were kept.')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not reset settings.')
    } finally {
      setSaving(false)
    }
  }

  async function handleTestLocal() {
    if (!apiToken || localTesting) return
    setLocalTesting(true)
    setError(null)
    try {
      const resp = await apiFetch('/settings/test-provider', apiToken, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'local',
          ollama_base_url: ollamaUrl.trim(),
          ollama_model: ollamaModel.trim(),
        }),
      })
      const data = await resp.json().catch(() => null)
      if (!resp.ok) {
        const detail = Array.isArray(data?.detail)
          ? data.detail.map((d: { msg?: string }) => d.msg).filter(Boolean).join(' ')
          : data?.detail
        throw new Error(detail || `HTTP ${resp.status}`)
      }
      const result = data as ProviderTestResult
      setLocalTest(result)
      if (Array.isArray(result.models)) setLocalModels(result.models)
    } catch (err) {
      setLocalTest({
        ok: false,
        provider: 'local',
        status: 'error',
        message: err instanceof Error ? err.message : 'Connection test failed.',
        models: [],
        model_available: false,
      })
    } finally {
      setLocalTesting(false)
    }
  }

  async function handleTestCloud() {
    if (!apiToken || cloudTesting) return
    setCloudTesting(true)
    setError(null)
    try {
      const resp = await apiFetch('/settings/test-provider', apiToken, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'cloud',
          openai_base_url: openaiBaseUrl.trim(),
          openai_model: openaiModel.trim(),
        }),
      })
      const data = await resp.json().catch(() => null)
      if (!resp.ok) {
        const detail = Array.isArray(data?.detail)
          ? data.detail.map((d: { msg?: string }) => d.msg).filter(Boolean).join(' ')
          : data?.detail
        throw new Error(detail || `HTTP ${resp.status}`)
      }
      setCloudTest(data as ProviderTestResult)
    } catch (err) {
      setCloudTest({
        ok: false,
        provider: 'cloud',
        status: 'error',
        message: err instanceof Error ? err.message : 'Cloud connection test failed.',
        models: [],
        model_available: false,
      })
    } finally {
      setCloudTesting(false)
    }
  }

  async function handleSaveApiKey() {
    if (!apiToken || credBusy) return
    const key = apiKeyInput.trim()
    if (!key) {
      setError('Enter an OpenAI API key before saving.')
      return
    }
    setCredBusy(true)
    setError(null)
    setNotice(null)
    try {
      const resp = await apiFetch('/settings/cloud-credentials', apiToken, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: key }),
      })
      const data = await resp.json().catch(() => null)
      if (!resp.ok) {
        const detail = Array.isArray(data?.detail)
          ? data.detail.map((d: { msg?: string }) => d.msg).filter(Boolean).join(' ')
          : data?.detail
        throw new Error(detail || `HTTP ${resp.status}`)
      }
      // Clear sensitive input immediately after saving.
      setApiKeyInput('')
      const next = data as SettingsSnapshot
      applySnapshot(next)
      onSettingsUpdated(next)
      setNotice('Cloud API key saved securely in OS credential storage.')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not store API key.')
    } finally {
      setCredBusy(false)
    }
  }

  async function handleRemoveApiKey() {
    if (!apiToken || credBusy) return
    setCredBusy(true)
    setError(null)
    setNotice(null)
    try {
      const resp = await apiFetch('/settings/cloud-credentials', apiToken, { method: 'DELETE' })
      const data = await resp.json().catch(() => null)
      if (!resp.ok) throw new Error(data?.detail || `HTTP ${resp.status}`)
      setApiKeyInput('')
      setCloudTest(null)
      const next = data as SettingsSnapshot
      applySnapshot(next)
      onSettingsUpdated(next)
      setNotice('Stored cloud API key removed.')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not remove API key.')
    } finally {
      setCredBusy(false)
    }
  }

  const dirty =
    snapshot !== null
    && (defaultProvider !== snapshot.default_provider
      || ollamaUrl.trim() !== snapshot.ollama_base_url
      || ollamaModel.trim() !== snapshot.ollama_model
      || ollamaNumCtx.trim() !== String(snapshot.ollama_num_ctx)
      || ollamaKeepAlive.trim() !== snapshot.ollama_keep_alive
      || openaiBaseUrl.trim() !== snapshot.openai_base_url
      || openaiModel.trim() !== snapshot.openai_model)

  const keySourceLabel = snapshot?.cloud_configured
    ? snapshot.cloud_key_source === 'credential_manager'
      ? 'Configured (Windows Credential Manager)'
      : 'Configured (environment variable)'
    : 'Not configured'

  return (
    <section className="settingsPanel" aria-label="GHOST Settings">
      <nav className="settingsTabs" aria-label="Settings sections">
        {SECTIONS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            className={`settingsTab${section === id ? ' active' : ''}`}
            onClick={() => setSection(id)}
            aria-current={section === id ? 'page' : undefined}
          >
            <Icon size={14}/> {label}
          </button>
        ))}
      </nav>

      <div className="settingsBody">
        {error && (
          <div className="settingsAlert error" role="alert">
            <XCircle size={14}/> <span>{error}</span>
          </div>
        )}
        {notice && (
          <div className="settingsAlert ok" role="status">
            <CheckCircle2 size={14}/> <span>{notice}</span>
          </div>
        )}

        {!apiToken && (
          <div className="settingsAlert error" role="alert">
            <XCircle size={14}/> <span>Backend session unavailable. Reconnect before editing settings.</span>
          </div>
        )}

        {loading && !snapshot && <p className="settingsMuted">Loading settings…</p>}

        {section === 'general' && (
          <div className="settingsSection">
            <h3>General Preferences</h3>
            <p className="settingsMuted">
              Default provider preferences persist in SQLite and apply to subsequent chat requests.
            </p>
            <label className="settingsField">
              <span>Default AI Provider</span>
              <select
                value={defaultProvider}
                disabled={!apiToken || saving}
                onChange={e => setDefaultProvider(e.target.value as 'local' | 'cloud')}
              >
                <option value="local">Local (Ollama — recommended)</option>
                <option value="cloud">Cloud (OpenAI)</option>
              </select>
            </label>
            <div className="settingsInfoGrid">
              <div><small>Active Local Model</small><b>{ollamaModel || '—'}</b></div>
              <div><small>Active Cloud Model</small><b>{openaiModel || '—'}</b></div>
              <div><small>Cloud Credentials</small><b>{keySourceLabel}</b></div>
              <div><small>Current Summary</small><b>{modelInfo}</b></div>
            </div>
            <div className="settingsActions">
              <button type="button" className="settingsBtn primary" disabled={!apiToken || saving || !dirty} onClick={() => { void handleSave() }}>
                <Save size={13}/> {saving ? 'Saving…' : 'Save'}
              </button>
              <button type="button" className="settingsBtn" disabled={!dirty || saving} onClick={handleCancel}>
                Cancel
              </button>
              <button type="button" className="settingsBtn" disabled={!apiToken || saving} onClick={() => { void handleReset() }}>
                <RotateCcw size={13}/> Reset to defaults
              </button>
            </div>
          </div>
        )}

        {section === 'providers' && (
          <div className="settingsSection">
            <h3>AI Provider Overview</h3>
            <p className="settingsMuted">
              GHOST supports local-first inference via Ollama with optional OpenAI cloud routing.
            </p>
            <div className="settingsCards">
              <div className="settingsCard">
                <div className="settingsCardHead"><Cpu size={15}/> <b>Ollama (Local)</b></div>
                <p>Endpoint: <code>{ollamaUrl}</code></p>
                <p>Model: <code>{ollamaModel}</code></p>
                <p>Status: {localTest ? localTest.message : 'Not tested yet'}</p>
                <button type="button" className="settingsBtn" onClick={() => setSection('local')}>
                  Configure Local
                </button>
              </div>
              <div className="settingsCard">
                <div className="settingsCardHead"><Cloud size={15}/> <b>OpenAI (Cloud)</b></div>
                <p>Model: <code>{openaiModel}</code></p>
                <p>Credentials: {keySourceLabel}</p>
                <p>Status: {cloudTest ? cloudTest.message : 'Not tested yet'}</p>
                <button type="button" className="settingsBtn" onClick={() => setSection('cloud')}>
                  Configure Cloud
                </button>
              </div>
            </div>
          </div>
        )}

        {section === 'local' && (
          <div className="settingsSection">
            <h3>Local Model (Ollama)</h3>
            <p className="settingsMuted">
              Configure the local Ollama server and model. GHOST will never automatically download large models.
            </p>
            <label className="settingsField">
              <span>Ollama Base URL</span>
              <input
                type="url"
                value={ollamaUrl}
                disabled={!apiToken || saving}
                onChange={e => setOllamaUrl(e.target.value)}
                placeholder="http://127.0.0.1:11434"
              />
            </label>
            <label className="settingsField">
              <span>Local Model Name</span>
              <input
                type="text"
                value={ollamaModel}
                disabled={!apiToken || saving}
                onChange={e => setOllamaModel(e.target.value)}
                placeholder="qwen2.5:3b"
                list="ghost-ollama-models"
              />
              <datalist id="ghost-ollama-models">
                {localModels.map(name => <option key={name} value={name} />)}
              </datalist>
            </label>
            {localModels.length > 0 && (
              <label className="settingsField">
                <span>Detected Local Models</span>
                <select
                  value={localModels.includes(ollamaModel) ? ollamaModel : ''}
                  onChange={e => { if (e.target.value) setOllamaModel(e.target.value) }}
                >
                  <option value="">Select an installed model…</option>
                  {localModels.map(name => <option key={name} value={name}>{name}</option>)}
                </select>
              </label>
            )}
            <label className="settingsField">
              <span>Context Window (Tokens)</span>
              <input
                type="number"
                min={512}
                max={32768}
                step={512}
                value={ollamaNumCtx}
                disabled={!apiToken || saving}
                onChange={e => setOllamaNumCtx(e.target.value)}
              />
              <small className="settingsMuted">
                Larger context windows use more RAM/VRAM. Range: 512–32768 tokens.
              </small>
            </label>
            <label className="settingsField">
              <span>Keep Model Loaded After Response</span>
              <select
                value={ollamaKeepAlive}
                disabled={!apiToken || saving}
                onChange={e => setOllamaKeepAlive(e.target.value)}
              >
                <option value="0">Unload after response (0)</option>
                <option value="1m">1 minute (1m)</option>
                <option value="5m">5 minutes (5m)</option>
                <option value="10m">10 minutes (10m)</option>
                <option value="30m">30 minutes (30m)</option>
                <option value="1h">1 hour (1h)</option>
                <option value="-1">Keep loaded indefinitely (-1)</option>
              </select>
              {ollamaKeepAlive === '-1' && (
                <small className="settingsAlert error" role="alert">
                  Keeping a model loaded indefinitely can consume RAM and VRAM until it is unloaded or Ollama is stopped.
                </small>
              )}
              {ollamaKeepAlive === '0' && (
                <small className="settingsMuted">
                  Unloading after each response frees memory immediately, but the next request may take longer while the model reloads.
                </small>
              )}
            </label>
            <div className="settingsActions">
              <button type="button" className="settingsBtn primary" disabled={!apiToken || saving || !dirty} onClick={() => { void handleSave() }}>
                <Save size={13}/> {saving ? 'Saving…' : 'Save'}
              </button>
              <button type="button" className="settingsBtn" disabled={!apiToken || localTesting} onClick={() => { void handleTestLocal() }}>
                <RefreshCw size={13}/> {localTesting ? 'Testing…' : 'Test Connection & Refresh Models'}
              </button>
              <button type="button" className="settingsBtn" disabled={!dirty || saving} onClick={handleCancel}>
                Cancel
              </button>
            </div>
            {localTest && (
              <div className={`settingsAlert ${localTest.ok ? 'ok' : 'error'}`} role="status">
                {localTest.ok ? <CheckCircle2 size={14}/> : <XCircle size={14}/>}
                <span>{localTest.message}</span>
              </div>
            )}
          </div>
        )}

        {section === 'cloud' && (
          <div className="settingsSection">
            <h3>Cloud Model (OpenAI)</h3>
            <p className="settingsMuted">
              API keys are stored securely in Windows Credential Manager and are never returned to the frontend or written to SQLite.
            </p>
            <div className="settingsInfoGrid">
              <div><small>Credential Status</small><b>{keySourceLabel}</b></div>
              <div><small>OS Secure Storage</small><b>{snapshot?.credential_storage_available ? 'Available' : 'Unavailable'}</b></div>
            </div>
            <label className="settingsField">
              <span>OpenAI-Compatible Base URL</span>
              <input
                type="url"
                value={openaiBaseUrl}
                disabled={!apiToken || saving}
                onChange={e => setOpenaiBaseUrl(e.target.value)}
                placeholder="https://api.openai.com/v1"
              />
            </label>
            <label className="settingsField">
              <span>OpenAI Model</span>
              <input
                type="text"
                value={openaiModel}
                disabled={!apiToken || saving}
                onChange={e => setOpenaiModel(e.target.value)}
                placeholder="gpt-4.1-mini"
              />
            </label>
            <label className="settingsField">
              <span><KeyRound size={12}/> {snapshot?.cloud_configured ? 'Update OpenAI API Key' : 'Add OpenAI API Key'}</span>
              <input
                type="password"
                value={apiKeyInput}
                autoComplete="off"
                disabled={!apiToken || credBusy || !snapshot?.credential_storage_available}
                onChange={e => setApiKeyInput(e.target.value)}
                placeholder={snapshot?.cloud_configured ? '•••••••••••••••• (enter new key to replace)' : 'sk-...'}
              />
            </label>
            <div className="settingsActions">
              <button type="button" className="settingsBtn primary" disabled={!apiToken || credBusy || !apiKeyInput.trim() || !snapshot?.credential_storage_available} onClick={() => { void handleSaveApiKey() }}>
                <KeyRound size={13}/> {credBusy ? 'Saving…' : 'Save API Key'}
              </button>
              <button type="button" className="settingsBtn danger" disabled={!apiToken || credBusy || snapshot?.cloud_key_source !== 'credential_manager'} onClick={() => { void handleRemoveApiKey() }}>
                <Trash2 size={13}/> Remove API Key
              </button>
              <button type="button" className="settingsBtn" disabled={!apiToken || saving || !dirty} onClick={() => { void handleSave() }}>
                <Save size={13}/> Save Model
              </button>
              <button
                type="button"
                className="settingsBtn"
                disabled={!apiToken || saving || openaiBaseUrl.trim() === (snapshot?.defaults.openai_base_url ?? 'https://api.openai.com/v1')}
                onClick={() => setOpenaiBaseUrl(snapshot?.defaults.openai_base_url ?? 'https://api.openai.com/v1')}
              >
                <RotateCcw size={13}/> Default URL
              </button>
              <button type="button" className="settingsBtn" disabled={!apiToken || cloudTesting} onClick={() => { void handleTestCloud() }}>
                <RefreshCw size={13}/> {cloudTesting ? 'Testing…' : 'Test Cloud Connection'}
              </button>
            </div>
            {cloudTest && (
              <div className={`settingsAlert ${cloudTest.ok ? 'ok' : 'error'}`} role="status">
                {cloudTest.ok ? <CheckCircle2 size={14}/> : <XCircle size={14}/>}
                <span>{cloudTest.message}</span>
              </div>
            )}
          </div>
        )}

        {section === 'diagnostics' && (
          <div className="settingsSection">
            <h3>Connection & Diagnostics</h3>
            <div className="settingsInfoGrid">
              <div><small>Backend State</small><b>{backend.state}</b></div>
              <div><small>Configuration State</small><b>{configState}</b></div>
              <div><small>Backend PID</small><b>{backend.pid ?? '—'}</b></div>
              <div><small>Instance ID</small><b>{backend.instance_id ?? '—'}</b></div>
            </div>
            <p className="settingsMuted">{backend.message}</p>
            <div className="settingsActions">
              {isTauri() && backend.retry_allowed && (
                <button type="button" className="settingsBtn" onClick={onRetryConnection}>
                  <RefreshCw size={13}/> Retry connection
                </button>
              )}
              {backend.state === 'ready' && configState === 'failed' && (
                <button type="button" className="settingsBtn" onClick={onRetryConfiguration}>
                  <RefreshCw size={13}/> Retry configuration
                </button>
              )}
              <button type="button" className="settingsBtn" disabled={!apiToken || loading} onClick={() => { void fetchSettings() }}>
                <RefreshCw size={13}/> Refresh settings
              </button>
              <button type="button" className="settingsBtn primary" disabled={!apiToken || diagLoading} onClick={() => { void fetchDiagnostics() }}>
                <RefreshCw size={13}/> {diagLoading ? 'Refreshing…' : 'Refresh Resources'}
              </button>
            </div>

            <div className="diagHeader">
              <h4>Hardware & Runtime Resources</h4>
              {diagnostics && (
                <span className="settingsMuted">
                  Updated: {new Date(diagnostics.timestamp).toLocaleTimeString()}
                </span>
              )}
            </div>

            {diagError && (
              <div className="settingsAlert error" role="alert">
                <XCircle size={14}/> <span>{diagError}</span>
              </div>
            )}

            {diagLoading && !diagnostics && <p className="settingsMuted">Inspecting system resources…</p>}

            {diagnostics && (
              <div className="diagGrid">
                <div className="settingsCard">
                  <div className="settingsCardHead"><Cpu size={15}/> <b>System</b></div>
                  <p>CPU: <b>{diagnostics.host.cpu.name ?? 'Unavailable'}</b></p>
                  <p>Cores: <b>{diagnostics.host.cpu.physical_cores ?? '—'} physical / {diagnostics.host.cpu.logical_cores ?? '—'} logical</b></p>
                  <p>Platform: <b>{diagnostics.host.platform} {diagnostics.host.platform_release ?? ''} ({diagnostics.host.architecture ?? '—'})</b></p>
                  <p>Backend RSS: <b>{formatGiB(diagnostics.process.memory_rss_bytes)}</b> (PID {diagnostics.process.pid})</p>
                </div>

                <div className="settingsCard">
                  <div className="settingsCardHead"><Activity size={15}/> <b>Memory (RAM)</b></div>
                  <p>Total: <b>{formatGiB(diagnostics.host.memory.total_bytes)}</b></p>
                  <p>Used: <b>{formatGiB(diagnostics.host.memory.used_bytes)}</b> · Available: <b>{formatGiB(diagnostics.host.memory.available_bytes)}</b></p>
                  <div className="diagBarWrap" aria-label={`RAM usage ${diagnostics.host.memory.percent ?? 0}%`}>
                    <div className="diagBarFill" style={{ width: `${Math.min(100, Math.max(0, diagnostics.host.memory.percent ?? 0))}%` }} />
                  </div>
                  <p>Utilization: <b>{diagnostics.host.memory.percent !== null ? `${diagnostics.host.memory.percent}%` : 'Unavailable'}</b></p>
                </div>

                <div className="settingsCard">
                  <div className="settingsCardHead"><ShieldCheck size={15}/> <b>GPU (NVIDIA)</b></div>
                  {diagnostics.gpu.available && diagnostics.gpu.devices.length > 0 ? (
                    diagnostics.gpu.devices.map((dev, idx) => {
                      const vramPct =
                        dev.vram_total_bytes && dev.vram_used_bytes !== null
                          ? Math.round((dev.vram_used_bytes / dev.vram_total_bytes) * 1000) / 10
                          : 0
                      return (
                        <div key={`${dev.name}-${idx}`} className="diagDevice">
                          <p><b>{dev.name}</b></p>
                          <p>VRAM: <b>{formatGiB(dev.vram_used_bytes)} / {formatGiB(dev.vram_total_bytes)}</b> (Free: {formatGiB(dev.vram_free_bytes)})</p>
                          <div className="diagBarWrap" aria-label={`VRAM usage ${vramPct}%`}>
                            <div className="diagBarFill" style={{ width: `${Math.min(100, Math.max(0, vramPct))}%` }} />
                          </div>
                          <p>
                            Utilization: <b>{dev.utilization_percent !== null ? `${dev.utilization_percent}%` : '—'}</b>
                            {' · '}Temp: <b>{dev.temperature_c !== null ? `${dev.temperature_c} °C` : '—'}</b>
                          </p>
                        </div>
                      )
                    })
                  ) : (
                    <p className="settingsMuted">{diagnostics.gpu.message ?? 'NVIDIA GPU telemetry unavailable.'}</p>
                  )}
                </div>

                <div className="settingsCard">
                  <div className="settingsCardHead"><Cpu size={15}/> <b>Ollama Runtime</b></div>
                  <p>Status: <b>{diagnostics.ollama.available ? 'Connected' : 'Unavailable'}</b> · Version: <b>{diagnostics.ollama.version ?? '—'}</b></p>
                  <p>Configured Model: <code>{diagnostics.ollama.configured_model}</code></p>
                  <p>
                    Configured Context: <code>{diagnostics.ollama.configured_num_ctx ?? '—'}</code>
                    {' · '}Keep-Alive: <code>{diagnostics.ollama.configured_keep_alive ?? '—'}</code>
                  </p>
                  {!diagnostics.ollama.available && diagnostics.ollama.message && (
                    <p className="settingsMuted">{diagnostics.ollama.message}</p>
                  )}
                  <div className="diagSubList">
                    <small>Installed Models ({diagnostics.ollama.installed_models.length})</small>
                    {diagnostics.ollama.installed_models.length === 0 ? (
                      <p className="settingsMuted">None detected.</p>
                    ) : (
                      diagnostics.ollama.installed_models.map(m => {
                        const isConfigured = m.name === diagnostics.ollama.configured_model
                        const isRunning = diagnostics.ollama.running_models.some(r => r.name === m.name)
                        return (
                          <div key={m.name} className="diagModelRow">
                            <code>{m.name}</code>
                            <span>{formatGiB(m.size_bytes)}</span>
                            {isConfigured && <em className="diagTag">Default</em>}
                            {isRunning && <em className="diagTag live">Loaded</em>}
                          </div>
                        )
                      })
                    )}
                  </div>
                  <div className="diagSubList">
                    <small>Currently Running ({diagnostics.ollama.running_models.length})</small>
                    {diagnostics.ollama.running_models.length === 0 ? (
                      <p className="settingsMuted">No models currently loaded in memory.</p>
                    ) : (
                      diagnostics.ollama.running_models.map(r => (
                        <div key={r.name} className="diagModelRow">
                          <code>{r.name}</code>
                          <span>RAM: {formatGiB(r.size_bytes)} · VRAM: {formatGiB(r.size_vram_bytes)}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            )}

            <div className="diagHeader">
              <h4>Model Lifecycle</h4>
              {assessment && (
                <span className="settingsMuted">
                  Status: <b>{assessment.status}</b>
                </span>
              )}
            </div>

            {lifecycleFeedback && (
              <div className={`settingsAlert ${lifecycleFeedback.ok ? 'ok' : 'error'}`} role="status">
                {lifecycleFeedback.ok ? <CheckCircle2 size={14}/> : <XCircle size={14}/>}
                <span>{lifecycleFeedback.message}</span>
              </div>
            )}

            {assessment && (
              <div className="settingsCard">
                <div className="settingsInfoGrid">
                  <div><small>Configured Model</small><b>{assessment.configured_model}</b></div>
                  <div><small>Installed</small><b>{assessment.installed === true ? 'Yes' : assessment.installed === false ? 'Missing' : 'Unknown'}</b></div>
                  <div><small>Currently Loaded</small><b>{assessment.loaded === true ? 'Loaded' : assessment.loaded === false ? 'Not loaded' : 'Unknown'}</b></div>
                  <div><small>Context / Keep-Alive</small><b>{assessment.configured_num_ctx} / {assessment.configured_keep_alive}</b></div>
                  <div><small>Available RAM</small><b>{formatGiB(assessment.available_ram_bytes)}{assessment.ram_percent !== null ? ` (${assessment.ram_percent}% used)` : ''}</b></div>
                  <div><small>GPU VRAM</small><b>{assessment.gpu_available ? `${formatGiB(assessment.available_vram_bytes)} free / ${formatGiB(assessment.total_vram_bytes)}` : 'Unavailable'}</b></div>
                </div>
                <p><b>Recommendation:</b> {assessment.recommendation}</p>
                {assessment.warnings.length > 0 && (
                  <ul className="diagWarnings">
                    {assessment.warnings.map((w, idx) => <li key={idx}>{w}</li>)}
                  </ul>
                )}
              </div>
            )}

            <div className="settingsActions">
              <button
                type="button"
                className="settingsBtn"
                disabled={!apiToken || assessLoading || lifecycleBusy}
                onClick={() => { void fetchAssessment() }}
              >
                <RefreshCw size={13}/> {assessLoading ? 'Assessing…' : 'Assess Resources'}
              </button>
              <button
                type="button"
                className="settingsBtn primary"
                disabled={!apiToken || lifecycleBusy || !assessment?.can_load}
                onClick={() => { void handleLoadModel() }}
              >
                <Cpu size={13}/> {lifecycleBusy ? 'Working…' : 'Load Configured Model'}
              </button>
              <button
                type="button"
                className="settingsBtn danger"
                disabled={!apiToken || lifecycleBusy || !assessment?.can_unload}
                onClick={() => setConfirmUnloadOpen(true)}
              >
                <Trash2 size={13}/> Unload Configured Model
              </button>
            </div>

            {confirmUnloadOpen && (
              <div className="settingsAlert error" role="alertdialog" aria-label="Confirm model unload">
                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', width: '100%' }}>
                  <span>
                    Unloading this model affects the shared Ollama service. Other applications using this model may need to load it again.
                  </span>
                  <div className="settingsActions">
                    <button
                      type="button"
                      className="settingsBtn danger"
                      disabled={lifecycleBusy}
                      onClick={() => { void handleConfirmUnload() }}
                    >
                      Confirm Unload
                    </button>
                    <button
                      type="button"
                      className="settingsBtn"
                      disabled={lifecycleBusy}
                      onClick={() => setConfirmUnloadOpen(false)}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {section === 'about' && (
          <div className="settingsSection">
            <h3>About GHOST</h3>
            <div className="settingsInfoGrid">
              <div><small>Version</small><b>{appVersion}</b></div>
              <div><small>Architecture</small><b>Tauri 2 · React · FastAPI · SQLite</b></div>
              <div><small>Local Inference</small><b>Ollama (loopback)</b></div>
              <div><small>Security</small><b>Per-launch Bearer Auth + OS Credential Manager</b></div>
            </div>
            <p className="settingsMuted">
              GHOST is a Windows-first, approval-aware personal AI desktop assistant. API tokens remain in memory only and cloud API keys are stored using Windows Credential Manager.
            </p>
          </div>
        )}
      </div>
    </section>
  )
}
