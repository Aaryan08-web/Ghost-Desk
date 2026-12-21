export type SseEvent =
  | { event: 'start'; data: { conversation_id: string; provider: string; request_id?: string } }
  | { event: 'delta'; data: { text: string } }
  | { event: 'done'; data: { conversation_id: string; provider: string; status: string } }
  | { event: 'error'; data: { message: string } }

function buildEvent(eventName: string, dataLines: string[]): SseEvent | null {
  if (!eventName || dataLines.length === 0) return null
  const payload = JSON.parse(dataLines.join('\n'))

  if (eventName === 'start' && payload && typeof payload.conversation_id === 'string') {
    return { event: 'start', data: payload }
  }
  if (eventName === 'delta' && payload && typeof payload.text === 'string') {
    return { event: 'delta', data: payload }
  }
  if (eventName === 'done' && payload && typeof payload.conversation_id === 'string') {
    return { event: 'done', data: payload }
  }
  if (eventName === 'error' && payload && typeof payload.message === 'string') {
    return { event: 'error', data: payload }
  }
  return null
}

/**
 * Incrementally parse SSE frames from a byte stream.
 * Handles LF, CRLF, and lone CR line endings (including CRLF split across
 * chunk boundaries), multi-byte UTF-8 sequences split across chunks,
 * multiple data lines, comments, and final events without a trailing blank line.
 */
export async function parseSseStream(
  stream: ReadableStream<Uint8Array>,
  onEvent: (event: SseEvent) => void,
): Promise<void> {
  const reader = stream.getReader()
  const decoder = new TextDecoder('utf-8')

  let buffer = ''
  let pendingCR = false
  let eventName = ''
  let dataLines: string[] = []

  const flushEvent = () => {
    const parsed = buildEvent(eventName, dataLines)
    eventName = ''
    dataLines = []
    if (parsed) onEvent(parsed)
  }

  const processLine = (line: string) => {
    if (line === '') {
      flushEvent()
      return
    }
    if (line.startsWith(':')) return

    const colonIdx = line.indexOf(':')
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx)
    let value = colonIdx === -1 ? '' : line.slice(colonIdx + 1)
    if (value.startsWith(' ')) value = value.slice(1)

    if (field === 'event') {
      eventName = value.trim()
    } else if (field === 'data') {
      dataLines.push(value)
    }
  }

  const feedText = (chunkText: string) => {
    if (!chunkText) return
    let start = 0
    if (pendingCR) {
      pendingCR = false
      if (chunkText[0] === '\n') {
        start = 1
      }
    }

    for (let i = start; i < chunkText.length; i++) {
      const ch = chunkText[i]
      if (ch === '\r') {
        processLine(buffer + chunkText.slice(start, i))
        buffer = ''
        if (i + 1 < chunkText.length) {
          if (chunkText[i + 1] === '\n') {
            i += 1
          }
        } else {
          pendingCR = true
        }
        start = i + 1
      } else if (ch === '\n') {
        processLine(buffer + chunkText.slice(start, i))
        buffer = ''
        start = i + 1
      }
    }

    if (start < chunkText.length) {
      buffer += chunkText.slice(start)
    }
  }

  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      feedText(decoder.decode(value, { stream: true }))
    }

    const tail = decoder.decode()
    if (tail) feedText(tail)
    if (buffer.length > 0) {
      processLine(buffer)
      buffer = ''
    }
    flushEvent()
  } finally {
    reader.releaseLock()
  }
}
