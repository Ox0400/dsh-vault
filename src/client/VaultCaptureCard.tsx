/**
 * Browser body of the `vault.save_credential` action card.
 *
 * The shared frame renders this body under a completed answer and hides the
 * fenced block that produced it; the body adds the Save control and the
 * recorded phase. A click records consent only — the assistant then performs
 * the write with `vault_add`, so the vault's access mode still governs it.
 *
 * @module dsh-vault/action-card/client
 */
import { useState } from 'react'
import type { ActionCardBodyProps } from '@deepseek-ai/dsh-client-ui-action-cards/client'
import type { VaultLocaleKey } from './locales.ts'

/** Locale namespace this body's copy belongs to. */
const NS = 'settings.vault'

/** Theme-token surfaces, used inline so the body needs no stylesheet of its own. */
const BUTTON_STYLE = {
  border: '1px solid var(--dsw-alias-border-interactive, #8a8a8a)',
  borderRadius: 6,
  padding: '4px 12px',
  background: 'transparent',
  color: 'inherit',
  font: 'inherit',
  cursor: 'pointer',
} as const

/** Phase text for a card the user already acted on. */
function phaseText(t: (key: VaultLocaleKey) => string, phase: string | undefined): string | undefined {
  switch (phase) {
    case 'approved': return t('cardApproved')
    case 'saved': return t('cardSaved')
    case 'already-saved': return t('cardAlreadySaved')
    case 'dismissed': return t('cardDismissed')
    default: return undefined
  }
}

/**
 * Render the card's frame summary plus Save or the recorded outcome.
 * @param props - frame-provided card state, locale translator, and action sender.
 * @returns the body element.
 */
export function VaultCaptureCardBody({ decision, act, summary, t }: ActionCardBodyProps<typeof NS>) {
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<string | undefined>(undefined)
  const phase = decision?.phase
  const status = phaseText(t, phase)

  const save = async (): Promise<void> => {
    setBusy(true)
    setFailure(undefined)
    try {
      const result = await act('save')
      if (result !== undefined && result.status === 'refused') setFailure(result.reason)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      {summary}
      {status === undefined
        ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 8 }}>
            <button type="button" disabled={busy} onClick={() => { void save() }} style={BUTTON_STYLE}>
              {busy ? t('cardSaving') : t('cardSave')}
            </button>
            {failure === undefined ? null : <span style={{ color: 'var(--dsw-alias-label-secondary, #666)' }}>{failure}</span>}
          </div>
        )
        : <p style={{ margin: '8px 0 0', color: 'var(--dsw-alias-label-secondary, #666)' }}>{status}</p>}
    </div>
  )
}
