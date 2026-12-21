import { useState } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { Check, Copy } from 'lucide-react'

function CodeBlock({ language, code }: { language: string; code: string }) {
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'failed'>('idle')

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(code)
      setCopyState('copied')
      window.setTimeout(() => setCopyState('idle'), 1800)
    } catch {
      setCopyState('failed')
      window.setTimeout(() => setCopyState('idle'), 2200)
    }
  }

  const label =
    copyState === 'copied' ? 'Copied' : copyState === 'failed' ? 'Copy failed' : 'Copy Code'

  return (
    <div className="mdCodeBlock">
      <div className="mdCodeHeader">
        <span className="mdCodeLang">{language || 'text'}</span>
        <button
          type="button"
          className="mdCopyBtn"
          onClick={() => { void handleCopy() }}
          aria-label={`Copy ${language || 'code'} snippet`}
        >
          {copyState === 'copied' ? <Check size={12}/> : <Copy size={12}/>}
          {label}
        </button>
      </div>
      <pre className="mdPre">
        <code>{code}</code>
      </pre>
    </div>
  )
}

export function MarkdownMessage({ content }: { content: string }) {
  return (
    <div className="mdBody">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          a({ href, children }) {
            return (
              <a href={href} target="_blank" rel="noopener noreferrer">
                {children}
              </a>
            )
          },
          table({ children }) {
            return (
              <div className="mdTableWrap">
                <table>{children}</table>
              </div>
            )
          },
          code({ className, children, ...props }) {
            const match = /language-([^\s]+)/.exec(className || '')
            const raw = String(children).replace(/\n$/, '')
            const isBlock = Boolean(match) || raw.includes('\n')
            if (isBlock) {
              return <CodeBlock language={match ? match[1] : 'text'} code={raw} />
            }
            return (
              <code className="mdInlineCode" {...props}>
                {children}
              </code>
            )
          },
          pre({ children }) {
            return <>{children}</>
          },
        }}
      >
        {content}
      </ReactMarkdown>
    </div>
  )
}
