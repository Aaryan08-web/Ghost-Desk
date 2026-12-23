import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildBreadcrumbs,
  diffLineKind,
  formatBytes,
  formatExclusionLabel,
  formatProposalStatusLabel,
} from '../src/workspaceHelpers.ts'

test('buildBreadcrumbs splits normalized relative paths cleanly', () => {
  assert.deepEqual(buildBreadcrumbs('MyProj', ''), [{ label: 'MyProj', path: '' }])
  assert.deepEqual(buildBreadcrumbs('MyProj', 'src\\core/app.py'), [
    { label: 'MyProj', path: '' },
    { label: 'src', path: 'src' },
    { label: 'core', path: 'src/core' },
    { label: 'app.py', path: 'src/core/app.py' },
  ])
})

test('formatBytes formats sizes predictably', () => {
  assert.equal(formatBytes(null), '—')
  assert.equal(formatBytes(0), '0 B')
  assert.equal(formatBytes(512), '512 B')
  assert.equal(formatBytes(2048), '2.0 KB')
  assert.equal(formatBytes(1024 * 1024 * 2.5), '2.50 MB')
})

test('formatExclusionLabel maps known exclusion reasons safely', () => {
  assert.equal(formatExclusionLabel('sensitive_file'), 'Excluded (sensitive)')
  assert.equal(formatExclusionLabel('reparse_point'), 'Blocked (link)')
  assert.equal(formatExclusionLabel('file_too_large'), 'Too large for preview')
  assert.equal(formatExclusionLabel('unsupported_type'), 'Unsupported type')
  assert.equal(formatExclusionLabel(null), null)
})

test('diffLineKind classifies unified diff lines accurately', () => {
  assert.equal(diffLineKind('--- a/file.py'), 'meta')
  assert.equal(diffLineKind('+++ b/file.py'), 'meta')
  assert.equal(diffLineKind('@@ -1,2 +1,3 @@'), 'hunk')
  assert.equal(diffLineKind('+added line'), 'add')
  assert.equal(diffLineKind('-removed line'), 'del')
  assert.equal(diffLineKind(' unchanged line'), 'ctx')
})

test('formatProposalStatusLabel distinguishes review states and staleness', () => {
  assert.equal(formatProposalStatusLabel('ready', false), 'Ready for review')
  assert.equal(formatProposalStatusLabel('ready', true), 'Stale')
  assert.equal(formatProposalStatusLabel('accepted', false), 'Accepted (plan only)')
  assert.equal(formatProposalStatusLabel('rejected', false), 'Rejected')
  assert.equal(formatProposalStatusLabel('rejected', true), 'Rejected')
})
