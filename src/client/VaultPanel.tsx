/**
 * Global Vault panel opened directly from the sidebar entry.
 *
 * The same VaultSection used inside Settings is mounted here in the main
 * column, with its own scroll container so the full entry management page is
 * reachable in one click from the sidebar (before the More menu).
 */
import type { ReactNode } from 'react'
import type { InjectFace, PropsLocale, PropsRuntime } from '@deepseek-ai/dsh-client-ui-slots/client'
import type {} from '@deepseek-ai/dsh-client-ui-layout/client'
import type {} from '@deepseek-ai/dsh-client-ui-sidebar/client'
import { VaultSection, type VaultSectionInjected, type VaultSectionProps } from './VaultSection.tsx'
import css from './VaultPanel.module.css'

/** Props assembled by the main-panel slot renderer. */
export type VaultPanelProps =
  PropsRuntime<'main'>
  & PropsLocale<'settings.vault'>
  & InjectFace<VaultSectionInjected>

/** Full-height, scrollable Vault page in the main column. */
export function VaultPanel(props: VaultPanelProps): ReactNode {
  return (
    <section className={css.page} aria-label={props.t('heading')}>
      <div className={css.scroller}>
        <div className={css.content}>
          <VaultSection {...(props as unknown as VaultSectionProps)} />
        </div>
      </div>
    </section>
  )
}

/** Sidebar navigation glyph for the Vault entry. */
export function VaultPanelIcon({ size }: PropsRuntime<'sidebar.panellist'>): ReactNode {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <rect x="4" y="10" width="16" height="11" rx="2" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
      <circle cx="12" cy="15.3" r="1.4" fill="currentColor" stroke="none" />
      <path d="M12 16.7v2.1" />
    </svg>
  )
}
