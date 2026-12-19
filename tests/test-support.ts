/**
 * Minimal Cordis service stubs shared by the integration-style specs.
 *
 * DSH 0.3 moved SystemPrompt behind `sessionProjections`, which itself needs
 * `sessionData`. The vault plugin never reads session data, so a tiny
 * registration handle is enough to activate those prerequisites without a
 * persistence backend.
 */
import type { Context } from '@deepseek-ai/cordis'
import type { Agent } from '@deepseek-ai/dsh-agent'

/** Provide a no-op `sessionData` service, enough for projection registration. */
export function provideTestSessionData(ctx: Context): void {
  const handle = {
    stateOf: () => undefined,
    readerFor: () => () => undefined,
    dispose: async () => {},
  }
  const register = () => {
    const dispose = () => Promise.resolve()
    return Object.assign(dispose, {
      then: (onFulfilled?: (value: unknown) => unknown, onRejected?: (reason: unknown) => unknown) =>
        Promise.resolve(handle).then(onFulfilled, onRejected),
      catch: (onRejected?: (reason: unknown) => unknown) => Promise.resolve(handle).catch(onRejected),
      finally: (onFinally?: () => void) => Promise.resolve(handle).finally(onFinally),
      [Symbol.toStringTag]: 'Promise' as const,
    })
  }
  ctx.provide('sessionData', {
    register,
    getStatesFromCache: () => undefined,
  } as never)
}

/** Provide a minimal `agents` service listing the given stand-in Agent. */
export function provideTestAgents(ctx: Context, agent: Agent): void {
  ctx.provide('agents', {
    list: () => [agent],
    get: () => agent,
  } as never)
}
