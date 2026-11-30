/**
 * Action value shared by the capture card's host half and its browser body.
 *
 * A module of its own because both faces import it: the host half's module
 * reaches the Node store, which must never enter the browser bundle.
 *
 * @module dsh-vault/capture-action
 */

/** Value of the `action-card` block's `action` field and of the kind registration. */
export const VAULT_CAPTURE_ACTION = 'vault.save_credential'
