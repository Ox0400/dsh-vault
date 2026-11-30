/**
 * Capture-consent card: the model offers to store a credential, the user clicks
 * Save, and the recorded decision reaches the model on its next request. The
 * card carries no secret, and the click writes nothing — the model's own
 * `vault_add` call stays the one write path.
 */

import { test, expect } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { openVault } from '../src/store.ts'
import {
  VAULT_CAPTURE_ACTION, VaultCaptureCard, vaultCaptureKind,
  type VaultCaptureDetails, type VaultCaptureDeps,
} from '../src/action-card.ts'

/** In-memory stand-in for the action-card registry the plugin injects. */
class FakeCards {
  readonly decisions = new Map<string, { cardId: string; action: string; phase: string; data?: Record<string, unknown> }>()
  readonly kinds: Array<{ action: string; details: { safeParse(value: unknown): { success: boolean; data?: unknown } } }> = []
  register(kind: FakeCards['kinds'][number]): () => void {
    this.kinds.push(kind)
    return () => { this.kinds.length = 0 }
  }
  view(): { proposals: Record<string, never>; decisions: Record<string, unknown> } {
    return { proposals: {}, decisions: Object.fromEntries(this.decisions) }
  }
  record(_agent: unknown, decision: { cardId: string; action: string; phase: string; data?: Record<string, unknown> }): void {
    this.decisions.set(decision.cardId, decision)
  }
}

const AGENT = { id: 'agent-1', session: { header: {} } }

/** One logged proposal, as the registry hands it to the kind. */
function proposal(title: string, cardId = 'card-1') {
  return {
    cardId, turn: 1, action: VAULT_CAPTURE_ACTION,
    title: `Save "${title}" to the vault?`, brief: 'Stores the credential you shared.',
    details: { title },
  }
}

async function withStore(run: (deps: VaultCaptureDeps, dir: string) => Promise<void>, opts: { accessMode?: 'readonly' | 'ask' | 'auto' } = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-vault-card-'))
  const store = await openVault({ masterPassword: 'card-test-master', path: join(dir, 'vault.json') })
  const deps: VaultCaptureDeps = {
    loadStore: async () => store,
    accessMode: () => opts.accessMode ?? 'auto',
  }
  try {
    await run(deps, dir)
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 })
  }
}

test('details keep the non-secret hints and reject a blank title', async () => {
  const kind = vaultCaptureKind(new FakeCards() as never, { loadStore: async () => { throw new Error('unused') }, accessMode: () => 'auto' })
  const parse = (kind.details as unknown as { safeParse(value: unknown): { success: boolean; data?: VaultCaptureDetails } }).safeParse

  const accepted = parse({ title: ' GitHub token ', kind: 'api-key', username: 'octo', url: 'https://github.com' })
  expect(accepted.success).toBe(true)
  expect(accepted.data).toEqual({ title: 'GitHub token', kind: 'api-key', username: 'octo', url: 'https://github.com' })

  // Unknown kinds and blank hints are dropped, never stored as given.
  expect(parse({ title: 'X', kind: 'not-a-kind', username: '  ' }).data).toEqual({ title: 'X' })
  expect(parse({ title: '   ' }).success).toBe(false)
  expect(parse({ title: '' }).success).toBe(false)
  expect(parse(null).success).toBe(false)
  expect(parse([{ title: 'X' }]).success).toBe(false)
})

test('saving an unrecorded title asks the model to write it', async () => {
  await withStore(async (deps) => {
    const cards = new FakeCards()
    const kind = vaultCaptureKind(cards as never, deps)
    const result = await kind.act(AGENT as never, proposal('GitHub token') as never, 'save')
    expect(result.status).toBe('settled')
    expect(cards.decisions.get('card-1')).toMatchObject({ cardId: 'card-1', action: VAULT_CAPTURE_ACTION, phase: 'approved' })
  })
})

test('an existing title settles as already-saved instead of duplicating it', async () => {
  await withStore(async (deps) => {
    const store = await deps.loadStore()
    const existing = await store.add({ title: 'GitHub token', kind: 'api-key' })
    const cards = new FakeCards()
    const kind = vaultCaptureKind(cards as never, deps)
    const result = await kind.act(AGENT as never, proposal('GitHub token') as never, 'save')
    expect(result.status).toBe('settled')
    expect(cards.decisions.get('card-1')).toMatchObject({ phase: 'already-saved', data: { id: existing.id } })
  })
})

test('readonly mode refuses the card and records nothing', async () => {
  await withStore(async (deps) => {
    const cards = new FakeCards()
    const kind = vaultCaptureKind(cards as never, deps)
    const result = await kind.act(AGENT as never, proposal('Token') as never, 'save')
    expect(result.status).toBe('refused')
    expect(cards.decisions.size).toBe(0)
  }, { accessMode: 'readonly' })
})

test('a locked or unconfigured vault refuses with the loader error', async () => {
  const cards = new FakeCards()
  const kind = vaultCaptureKind(cards as never, {
    loadStore: async () => { throw new Error('vault is locked — call vault_unlock to re-open it') },
    accessMode: () => 'auto',
  })
  const result = await kind.act(AGENT as never, proposal('Token') as never, 'save')
  expect(result).toMatchObject({ status: 'refused' })
  expect((result as { reason: string }).reason).toMatch(/locked/)
  expect(cards.decisions.size).toBe(0)
})

test('reconcile upgrades an approved card once the entry exists', async () => {
  await withStore(async (deps) => {
    const cards = new FakeCards()
    const kind = vaultCaptureKind(cards as never, deps)
    await kind.act(AGENT as never, proposal('GitHub token') as never, 'save')

    // The model has not written yet: the approved phase stays.
    await kind.reconcile?.(AGENT as never, proposal('GitHub token') as never)
    expect(cards.decisions.get('card-1')).toMatchObject({ phase: 'approved' })

    // The write landed: reconcile records the settled phase.
    const store = await deps.loadStore()
    await store.add({ title: 'GitHub token', kind: 'api-key' })
    await kind.reconcile?.(AGENT as never, proposal('GitHub token') as never)
    expect(cards.decisions.get('card-1')).toMatchObject({ phase: 'saved' })
  })
})

test('reconcile leaves a dismissed card alone', async () => {
  await withStore(async (deps) => {
    const cards = new FakeCards()
    const kind = vaultCaptureKind(cards as never, deps)
    const store = await deps.loadStore()
    await store.add({ title: 'GitHub token', kind: 'api-key' })
    await kind.reconcile?.(AGENT as never, proposal('GitHub token') as never)
    expect(cards.decisions.size).toBe(0)
  })
})

test('the card plugin registers the kind and unregisters with its fiber', async () => {
  const cards = new FakeCards()
  const disposers: Array<() => void> = []
  const ctx = {
    actionCards: cards,
    effect(fn: () => () => void) { disposers.push(fn()) },
  }
  new VaultCaptureCard(ctx as never, { loadStore: async () => { throw new Error('unused') }, accessMode: () => 'auto' })
  expect(cards.kinds).toHaveLength(1)
  expect(cards.kinds[0]?.action).toBe(VAULT_CAPTURE_ACTION)
  expect(cards.kinds[0]?.details.safeParse({ title: 'X' }).success).toBe(true)
  disposers.forEach(dispose => dispose())
  expect(cards.kinds).toHaveLength(0)
})
