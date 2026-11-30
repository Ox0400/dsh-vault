/**
 * Capture consent as an action card.
 *
 * When the user shares a credential in conversation, the model ends its answer
 * with one `action-card` block naming {@link VAULT_CAPTURE_ACTION}; the Web
 * client hides the block and renders a card with a Save button under the
 * answer. Clicking it records a decision that reaches the model on its next
 * request, and the model then stores the credential with `vault_add`.
 *
 * The block never carries the credential: it holds only the entry title and
 * non-secret hints, because the answer text (block included) is part of the
 * Session transcript. Nothing is written to the vault from this handler — a
 * user click records consent, and the existing write path (with its access
 * mode and approval channel) still governs the actual write.
 *
 * The kind is registered only where the composition provides `actionCards`
 * (the Web app does); without it the plugin keeps working and the model offers
 * capture in prose instead.
 *
 * @module dsh-vault/action-card
 */
import type { Agent } from '@deepseek-ai/dsh-agent'
import type { Context } from '@deepseek-ai/cordis'
import type {
  ActionCardDecision, ActionCardFields, ActionCardKind, ActionCardProposalOf,
  ActionCardResult, ActionCards, ActionCardView,
} from '@deepseek-ai/dsh-action-cards'
import { VAULT_CAPTURE_ACTION } from './capture-action.ts'
import type { VaultEntryKind, VaultStore } from './store.ts'

export { VAULT_CAPTURE_ACTION }

/** Entry kinds the block may name; anything else is dropped and the model re-decides at write time. */
const DETAIL_KINDS: ReadonlySet<string> = new Set([
  'login', 'ssh', 'api-key', 'secret', 'oauth', 'cookie', 'card', 'custom',
])

/** Fields the card's block may carry. Never a secret: `title` identifies the entry. */
export interface VaultCaptureDetails {
  /** Title the entry will be created under. */
  readonly title: string
  /** Optional kind hint for the entry. */
  readonly kind?: VaultEntryKind
  /** Optional non-secret identity hints, kept for display and duplicate checks. */
  readonly username?: string
  readonly host?: string
  readonly url?: string
}

/** Phases this kind records besides the shared `dismissed`. */
export type VaultCapturePhase = 'approved' | 'already-saved' | 'saved'

/** Services and store access one card action needs. */
export interface VaultCaptureDeps {
  /** Open the vault for a card action; rejects while it is locked or unconfigured. */
  loadStore(): Promise<VaultStore>
  /** Current vault access mode; `readonly` refuses the Save verb. */
  accessMode(): 'readonly' | 'ask' | 'auto'
}

/** Result of the details validator: the zod-free subset the registry actually calls. */
interface DetailsParse {
  safeParse(value: unknown): { readonly success: true; readonly data: VaultCaptureDetails } | { readonly success: false }
}

/** Read one card's `details` field, dropping anything unknown or blank. */
function readDetails(value: unknown): VaultCaptureDetails | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined
  const record = value as Record<string, unknown>
  const title = typeof record.title === 'string' ? record.title.trim() : ''
  if (title === '' || title.length > 200) return undefined
  const details: { -readonly [K in keyof VaultCaptureDetails]: VaultCaptureDetails[K] } = { title }
  if (typeof record.kind === 'string' && DETAIL_KINDS.has(record.kind)) details.kind = record.kind as VaultEntryKind
  for (const field of ['username', 'host', 'url'] as const) {
    const fieldValue = record[field]
    if (typeof fieldValue === 'string' && fieldValue.trim() !== '') details[field] = fieldValue.trim()
  }
  return details as VaultCaptureDetails
}

/** The registry only calls `safeParse` on a kind's details; a hand-rolled check keeps zod out of the dependency graph. */
const detailsSchema: DetailsParse = {
  safeParse(value: unknown) {
    const data = readDetails(value)
    return data === undefined ? { success: false as const } : { success: true as const, data }
  },
}

/** Id of a live entry with this title, matched case-insensitively like the model's own searches. */
function existingEntryId(store: VaultStore, title: string): string | undefined {
  const wanted = title.trim().toLowerCase()
  return store.list().find(entry => entry.title.trim().toLowerCase() === wanted)?.id
}

/** Own entries only: a browser-supplied id such as `toString` never reaches inherited members. */
function ownEntry<T>(record: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.hasOwn(record, key) ? record[key] : undefined
}

/**
 * Build the `vault.save_credential` kind.
 * @param cards - The card registry, for reading decisions and recording new ones.
 * @param deps - Store access and the current access mode.
 * @returns the kind, ready for `ctx.actionCards.register`.
 */
export function vaultCaptureKind(cards: ActionCards, deps: VaultCaptureDeps): ActionCardKind<VaultCaptureDetails> {
  /** Record one phase for this card and return the decision now in effect. */
  const record = (
    agent: Agent, cardId: ActionCardProposalOf<VaultCaptureDetails>['cardId'],
    phase: VaultCapturePhase, data?: ActionCardFields,
  ): ActionCardDecision => {
    const decision: ActionCardDecision = {
      cardId, action: VAULT_CAPTURE_ACTION, phase,
      ...data === undefined ? {} : { data },
    }
    cards.record(agent, decision)
    return decision
  }
  return {
    action: VAULT_CAPTURE_ACTION,
    details: detailsSchema as unknown as ActionCardKind<VaultCaptureDetails>['details'],
    verbs: { save: { global: true, writes: true } },
    // An approved card stays clickable until the write lands; the other phases settled it.
    openPhases: ['approved'],
    statusGuidance: 'Vault capture cards: approved means the user agreed to store that credential — write it with vault_add now; '
      + 'already-saved means an entry with that title was already present, so do not duplicate it; '
      + 'saved means the approved entry now exists in the vault; dismissed means the user declined, '
      + 'so do not offer it again in this conversation. A click records consent only: never treat it as the write itself.',
    async reconcile(agent: Agent, proposal: ActionCardProposalOf<VaultCaptureDetails>): Promise<void> {
      const view: ActionCardView = cards.view(agent.session)
      const decision = ownEntry(view.decisions, proposal.cardId)
      // Nothing to reconcile until the user approved the card.
      if (decision?.phase !== 'approved') return
      const store = await deps.loadStore().catch(() => undefined)
      if (store === undefined) return
      if (existingEntryId(store, proposal.details.title) === undefined) return
      record(agent, proposal.cardId, 'saved')
    },
    async act(
      agent: Agent, proposal: ActionCardProposalOf<VaultCaptureDetails>, verb: string,
    ): Promise<ActionCardResult> {
      if (verb !== 'save') return { status: 'refused', reason: `dsh-vault: unknown card action "${verb}"` }
      if (deps.accessMode() === 'readonly') {
        return { status: 'refused', reason: 'dsh-vault is in readonly mode, so the credential cannot be stored' }
      }
      let store: VaultStore
      try {
        store = await deps.loadStore()
      } catch (error) {
        return { status: 'refused', reason: error instanceof Error ? error.message : String(error) }
      }
      const existing = existingEntryId(store, proposal.details.title)
      return existing !== undefined
        ? { status: 'settled', decision: record(agent, proposal.cardId, 'already-saved', { id: existing }) }
        : { status: 'settled', decision: record(agent, proposal.cardId, 'approved') }
    },
  }
}

/**
 * Register the capture card for this plugin instance.
 *
 * A plugin of its own so a composition without `actionCards` merely leaves this
 * fiber waiting: the vault's tools, store and settings page are unaffected.
 */
export class VaultCaptureCard {
  static inject = ['actionCards']

  constructor(ctx: Context, deps: VaultCaptureDeps) {
    ctx.effect(
      () => ctx.actionCards.register(vaultCaptureKind(ctx.actionCards, deps)),
      'dsh-vault: capture card',
    )
  }
}
