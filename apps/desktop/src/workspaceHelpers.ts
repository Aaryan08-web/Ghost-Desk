export type BreadcrumbItem = {
  label: string
  path: string
}

export function buildBreadcrumbs(workspaceName: string, relativePath: string): BreadcrumbItem[] {
  const crumbs: BreadcrumbItem[] = [{ label: workspaceName || 'Workspace', path: '' }]
  const cleaned = relativePath.trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '')
  if (!cleaned) return crumbs
  const parts = cleaned.split('/').filter(Boolean)
  let acc = ''
  for (const part of parts) {
    acc = acc ? `${acc}/${part}` : part
    crumbs.push({ label: part, path: acc })
  }
  return crumbs
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) return '—'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

export function formatExclusionLabel(reason: string | null): string | null {
  switch (reason) {
    case 'sensitive_file':
      return 'Excluded (sensitive)'
    case 'reparse_point':
      return 'Blocked (link)'
    case 'file_too_large':
      return 'Too large for preview'
    case 'unsupported_type':
      return 'Unsupported type'
    default:
      return null
  }
}

export function diffLineKind(line: string): 'add' | 'del' | 'hunk' | 'meta' | 'ctx' {
  if (line.startsWith('+++') || line.startsWith('---')) return 'meta'
  if (line.startsWith('@@')) return 'hunk'
  if (line.startsWith('+')) return 'add'
  if (line.startsWith('-')) return 'del'
  return 'ctx'
}

export function formatProposalStatusLabel(status: string, stale: boolean): string {
  if (stale && status !== 'rejected') return 'Stale'
  switch (status) {
    case 'ready':
      return 'Ready for review'
    case 'accepted':
      return 'Accepted (plan only)'
    case 'rejected':
      return 'Rejected'
    case 'stale':
      return 'Stale'
    default:
      return status
  }
}
