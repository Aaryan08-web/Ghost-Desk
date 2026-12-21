import { useEffect, useState } from 'react'
import { Activity, AudioWaveform, BrainCircuit, Cpu, Globe2, MessageSquare, Mic, Send, Settings2, ShieldCheck, Sparkles } from 'lucide-react'

const API = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000/api'
type Message = { role: 'user' | 'assistant'; content: string }
export default function App() {
  const [messages, setMessages] = useState<Message[]>([{ role: 'assistant', content: 'Good day. GHOST desktop is online. Choose a model and start a conversation.' }])
  const [text, setText] = useState('')
  const [provider, setProvider] = useState<'local' | 'cloud'>('local')
  const [conversationId, setConversationId] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState('Connecting')
  const [modelInfo, setModelInfo] = useState('Loading model configuration')

  useEffect(() => {
    fetch(`${API}/health`).then(r => { if (!r.ok) throw new Error(); setStatus('Backend connected') }).catch(() => setStatus('Backend offline'))
    fetch(`${API}/config`).then(r => r.json()).then(c => setModelInfo(`Local: ${c.local_model} · Cloud: ${c.cloud_configured ? c.cloud_model : 'not configured'}`)).catch(() => setModelInfo('Model configuration unavailable'))
  }, [])

  async function send() {
    const value = text.trim()
    if (!value || busy) return
    setMessages(old => [...old, { role: 'user', content: value }])
    setText(''); setBusy(true)
    try {
      const response = await fetch(`${API}/chat`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: value, conversation_id: conversationId, provider }) })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Request failed')
      setConversationId(data.conversation_id)
      setMessages(old => [...old, { role: 'assistant', content: data.response }])
    } catch (error) {
      setMessages(old => [...old, { role: 'assistant', content: `I couldn't complete that request: ${error instanceof Error ? error.message : 'Unknown error'}` }])
    } finally { setBusy(false) }
  }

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
      <header><div><div className="eyebrow">PERSONAL INTELLIGENCE / CONSOLE</div><h1>Good day.</h1><p>Your assistant is ready when you are.</p></div><div className="status"><i/> {status}</div></header>
      <section className="hero">
        <div className="orb"><div className="orbcore"><AudioWaveform size={48}/></div></div>
        <div className="heroCopy"><div className="eyebrow">GHOST CORE · DESKTOP EDITION</div><h2>Intelligence, at your command.</h2><p>Cloud and local model connectivity, unified through one assistant interface.</p><div className="chips"><span><Sparkles size={13}/> Hybrid AI</span><span><ShieldCheck size={13}/> Local-first</span></div></div>
      </section>
      <section className="chat">
        <div className="chathead"><div><b>Conversation</b><small>{modelInfo}</small></div><select value={provider} onChange={e => setProvider(e.target.value as 'local'|'cloud')}><option value="local">Local model</option><option value="cloud">Cloud model</option></select></div>
        <div className="messages">{messages.map((m,i)=><div className={`message ${m.role}`} key={i}><div className="avatar">{m.role==='assistant'?'G':'YOU'}</div><div><small>{m.role==='assistant'?'GHOST':'YOU'}</small><p>{m.content}</p></div></div>)}{busy && <div className="thinking">GHOST is thinking…</div>}</div>
        <form className="composer" onSubmit={e => { e.preventDefault(); void send() }}><input value={text} onChange={e=>setText(e.target.value)} placeholder="Message GHOST…" aria-label="Message GHOST"/><button disabled={busy || !text.trim()} aria-label="Send message"><Send size={18}/></button></form>
      </section>
      <footer><Mic size={14}/> Voice and wake-word services are being added in the next milestone <span>·</span> {modelInfo}</footer>
    </section>
  </main>
}
