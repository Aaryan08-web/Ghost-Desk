import assert from 'node:assert/strict'
import path from 'node:path'
import { after, before, test } from 'node:test'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

let viteServer
let MarkdownMessage
let copyCodeToClipboard

before(async () => {
  viteServer = await createServer({
    logLevel: 'silent',
    root: path.resolve(import.meta.dirname, '..'),
    server: { middlewareMode: true },
    appType: 'custom',
  })
  const mod = await viteServer.ssrLoadModule('/src/MarkdownMessage.tsx')
  MarkdownMessage = mod.MarkdownMessage
  copyCodeToClipboard = mod.copyCodeToClipboard
})

after(async () => {
  if (viteServer) {
    await viteServer.close()
  }
})

test('renders inline code distinctly from fenced code blocks', () => {
  const html = renderToStaticMarkup(
    React.createElement(MarkdownMessage, { content: 'Use `inlineVal` in code.' }),
  )
  assert.match(html, /class="mdInlineCode"[^>]*>inlineVal<\/code>/)
  assert.doesNotMatch(html, /class="mdCodeBlock"/)
})

test('renders fenced code with language label', () => {
  const html = renderToStaticMarkup(
    React.createElement(MarkdownMessage, { content: '```python\nprint("hi")\n```' }),
  )
  assert.match(html, /class="mdCodeBlock"/)
  assert.match(html, /class="mdCodeLang">python<\/span>/)
  assert.match(html, /Copy Code/)
  assert.match(html, /print\(&quot;hi&quot;\)/)
})

test('renders fenced code without language using text label', () => {
  const html = renderToStaticMarkup(
    React.createElement(MarkdownMessage, { content: '```\nsingle-line-block\n```' }),
  )
  assert.match(html, /class="mdCodeBlock"/)
  assert.match(html, /class="mdCodeLang">text<\/span>/)
  assert.match(html, /single-line-block/)
})

test('renders empty fenced code block cleanly with text label', () => {
  const html = renderToStaticMarkup(
    React.createElement(MarkdownMessage, { content: '```\n```' }),
  )
  assert.match(html, /class="mdCodeBlock"/)
  assert.match(html, /class="mdCodeLang">text<\/span>/)
  assert.match(html, /<pre class="mdPre"><code><\/code><\/pre>/)
})

test('renders safe links, tables, and strips raw HTML', () => {
  const md = '[Docs](https://example.com)\n\n| A | B |\n| - | - |\n| 1 | 2 |\n\n<script>alert(1)</script>'
  const html = renderToStaticMarkup(React.createElement(MarkdownMessage, { content: md }))
  assert.match(html, /rel="noopener noreferrer"/)
  assert.match(html, /class="mdTableWrap"/)
  assert.doesNotMatch(html, /<script>/)
})

test('copyCodeToClipboard returns copied on success and failed on error', async () => {
  let received = null
  const ok = await copyCodeToClipboard('print("hi")', {
    writeText: async text => {
      received = text
    },
  })
  assert.equal(ok, 'copied')
  assert.equal(received, 'print("hi")')

  const fail = await copyCodeToClipboard('print("hi")', {
    writeText: async () => {
      throw new Error('clipboard denied')
    },
  })
  assert.equal(fail, 'failed')

  const missing = await copyCodeToClipboard('print("hi")', undefined)
  assert.equal(missing, 'failed')
})
