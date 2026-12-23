export type MemoryCategory =
  | 'user_preference'
  | 'personal_context'
  | 'project_context'
  | 'workflow_preference'
  | 'technical_context'

export type MemoryItemSummary = {
  memory_id: string
  category: MemoryCategory
  memory_key: string
  content: string
  updated_at: string
}

export const MEMORY_CATEGORY_LABELS: Record<MemoryCategory, string> = {
  user_preference: 'User Preference',
  personal_context: 'Personal Context',
  project_context: 'Project Context',
  workflow_preference: 'Workflow Preference',
  technical_context: 'Technical Context',
}

export function formatMemoryCategory(category: string): string {
  return MEMORY_CATEGORY_LABELS[category as MemoryCategory] ?? category
}

export function buildMemoryQueryString(category: string, searchQuery: string, limit = 200): string {
  const params = new URLSearchParams({ limit: String(limit) })
  if (category) params.set('category', category)
  const trimmed = searchQuery.trim()
  if (trimmed) params.set('query', trimmed)
  return params.toString()
}

export function validateMemoryDraft(key: string, content: string): string | null {
  const cleanKey = key.trim()
  const cleanContent = content.trim()
  if (!cleanKey) return 'Memory key is required.'
  if (cleanKey.length > 120) return 'Memory key must be at most 120 characters.'
  if (!cleanContent) return 'Memory content is required.'
  if (cleanContent.length > 4000) return 'Memory content must be at most 4000 characters.'
  return null
}
