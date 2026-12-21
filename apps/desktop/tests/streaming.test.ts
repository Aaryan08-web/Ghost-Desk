import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseSseStream, type SseEvent } from '../src/streaming.ts'

function streamFromChunks(chunks: Array<string | Uint8Array>): ReadableStream<Uint8Array> {
  const enc = new TextEncoder()
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(typeof chunk === 'string' ? enc.encode(chunk) : chunk)
      }
      controller.close()
    },
  })
}

async function collect(chunks: Array<string | Uint8Array>): Promise<SseEvent[]> {
  const events: SseEvent[] = []
  await parseSseStream(streamFromChunks(chunks), event => events.push(event))
  return events
}

test('parses LF, CRLF, and lone CR line endings', async () => {
  const lf = await collect(['event: delta\ndata: {"text":"lf"}\n\n'])
  const crlf = await collect(['event: delta\r\ndata: {"text":"crlf"}\r\n\r\n'])
  const cr = await collect(['event: delta\rdata: {"text":"cr"}\r\r'])
  assert.deepEqual(lf, [{ event: 'delta', data: { text: 'lf' } }])
  assert.deepEqual(crlf, [{ event: 'delta', data: { text: 'crlf' } }])
  assert.deepEqual(cr, [{ event: 'delta', data: { text: 'cr' } }])
})

test('does not falsely split an event when CRLF is divided across chunks', async () => {
  const events = await collect([
    'event: delta\r',
    '\ndata: {"text":"split-crlf"}\r',
    '\n\r',
    '\n',
  ])
  assert.deepEqual(events, [{ event: 'delta', data: { text: 'split-crlf' } }])
})

test('decodes split multi-byte UTF-8 English, Hindi, and emoji across chunks', async () => {
  const enc = new TextEncoder()
  const full = enc.encode('event: delta\ndata: {"text":"Hello नमस्ते 🚀"}\n\n')
  const hiIdx = full.indexOf(enc.encode('न')[0])
  const events = await collect([
    full.subarray(0, hiIdx + 1),
    full.subarray(hiIdx + 1, hiIdx + 2),
    full.subarray(hiIdx + 2, hiIdx + 5),
    full.subarray(hiIdx + 5),
  ])
  assert.deepEqual(events, [{ event: 'delta', data: { text: 'Hello नमस्ते 🚀' } }])
})

test('handles multiple events in one chunk, comments, empty lines, multi-data lines, and EOF event', async () => {
  const raw = [
    ': keep-alive comment',
    '',
    'event: start',
    'data: {"conversation_id":"c1","provider":"local"}',
    '',
    'event: delta',
    'data: {"text":',
    'data: "multi-line-json"}',
    '',
    'event: error',
    'data: {"message":"safe error"}',
    '',
    'event: done',
    'data: {"conversation_id":"c1","provider":"local","status":"completed"}',
  ].join('\n')
  const events = await collect([raw])
  assert.deepEqual(events, [
    { event: 'start', data: { conversation_id: 'c1', provider: 'local' } },
    { event: 'delta', data: { text: 'multi-line-json' } },
    { event: 'error', data: { message: 'safe error' } },
    { event: 'done', data: { conversation_id: 'c1', provider: 'local', status: 'completed' } },
  ])
})
