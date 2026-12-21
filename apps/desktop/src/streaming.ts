export type SseEvent =
  | { event: 'start'; data: { conversation_id: string; provider: string; request_id?: string } }
  | { event: 'delta'; data: { text: string } }
  | { event: 'done'; data: { conversation_id: string; provider: string; status: string } }
  | { event: 'error'; data: { message: string } }

function parseFrame(rawFrame: string): SseEvent | null {
  let eventName = ''
  const dataLines: string[] = []

  for (const line of rawFrame.split('\n')) {
    if (!line || line.startsWith(':')) continue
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
 * Handles arbitrary chunk splits, CRLF/LF line endings, and multi-byte UTF-8
 * sequences split across network chunk boundaries.
 */
export async function parseSseStream(
  stream: ReadableStream<Uint8Array>,
  onEvent: (event: SseEvent) => void,
): Promise<void> {
  const reader = stream.getReader()
  const decoder = new TextDecoder('utf-8')
  let buffer = ''

  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break

      buffer += decoder.decode(value, { stream: true })
      buffer = buffer.replace(/\r\n/g, '\n').replace(/\r/g, '\n')

      let sepIdx = buffer.indexOf('\n\n')
      while (sepIdx !== -1) {
        const frame = buffer.slice(0, sepIdx)
        buffer = buffer.slice(sepIdx + 2)
        const parsed = parseFrame(frame)
        if (parsed) onEvent(parsed)
        sepIdx = buffer.indexOf('\n\n')
      }
    }

    buffer += decoder.decode()
    buffer = buffer.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
    if (buffer.trim()) {
      const parsed = parseFrame(buffer)
      if (parsed) onEvent(parsed)
    }
  } finally {
    reader.releaseLock()
  }
}
