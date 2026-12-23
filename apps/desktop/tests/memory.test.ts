import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildMemoryQueryString,
  formatMemoryCategory,
  validateMemoryDraft,
} from '../src/memoryHelpers.ts'

test('formatMemoryCategory maps known categories and falls back safely', () => {
  assert.equal(formatMemoryCategory('user_preference'), 'User Preference')
  assert.equal(formatMemoryCategory('technical_context'), 'Technical Context')
  assert.equal(formatMemoryCategory('custom_other'), 'custom_other')
})

test('buildMemoryQueryString encodes category and trimmed search query', () => {
  assert.equal(buildMemoryQueryString('', '   '), 'limit=200')
  assert.equal(
    buildMemoryQueryString('project_context', '  Ghost Desk  ', 50),
    'limit=50&category=project_context&query=Ghost+Desk',
  )
})

test('validateMemoryDraft rejects empty and oversized fields', () => {
  assert.equal(validateMemoryDraft('', 'hello'), 'Memory key is required.')
  assert.equal(validateMemoryDraft('key', '   '), 'Memory content is required.')
  assert.equal(validateMemoryDraft('k'.repeat(121), 'ok'), 'Memory key must be at most 120 characters.')
  assert.equal(validateMemoryDraft('key', 'x'.repeat(4001)), 'Memory content must be at most 4000 characters.')
  assert.equal(validateMemoryDraft('Editor', 'Use VS Code'), null)
})
