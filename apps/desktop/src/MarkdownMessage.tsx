import { isValidElement, useState } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { Check, Copy } from 'lucide-react'

export async function copyCodeToClipboard(
  code: string,
  clipboard: Pick<Clipboard, 'writeText'> | undefined = globalThis.navigator?.clipboard,
): Promise<'copied' | 'failed'> {
  if (!clipboard || typeof clipboard.writeText !== 'function') {
    return 'failed'
  }
  try {
    await clipboard.writeText(code)
    return 'copied'
  } catch {
    return 'failed'
  }
}

function CodeBlock({ language, code }: { language: string; code: string }) {
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'failed'>('idle')

  async function handleCopy() {
    const result = await copyCodeToClipboard(code)
    setCopyState(result)
    window.setTimeout(() => setCopyState('idle'), result === 'copied' ? 1800 : 2200)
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
          pre({ children }) {
            if (isValidElement<{ className?: string; children?: React.ReactNode }>(children)) {
              const className = children.props.className || ''
              const match = /language-([^\s]+)/.exec(className)
              const rawText =
                children.props.children === undefined || children.props.children === null
                  ? ''
                  : String(children.props.children).replace(/\n$/, '')
              return <CodeBlock language={match ? match[1] : 'text'} code={rawText} />
            }
            return <CodeBlock language="text" code={children ? String(children).replace(/\n$/, '') : ''} />
          },
          code({ className, children, ...props }) {
            return (
              <code className={className ? `mdInlineCode ${className}` : 'mdInlineCode'} {...props}>
                {children}
              </code>
            )
          },
        }}
      >
        {content}
      </ReactMarkdown>
    </div>
  )
}
