/**
 * Standalone tsdown config for dsh-vault's browser bundle.
 *
 * Emits the same closure-factory artifact DSH's `clientBundle()` preset emits
 * (packages/client/tsdown.client.ts): the bundle calls
 * `window.__ModuleLoader__.load({ id, factory, meta })`, resolves module-table
 * entries through the injected `require`, and inlines everything else.
 *
 * Compiled CSS is published through the deferred stylesheet metadata
 * (`meta().stylesheets`), not installed as a side effect of the factory: the
 * Web renderer owns the style elements, so disabling or hot-replacing the
 * plugin removes or updates its styles instead of leaking a `<style>` node
 * until the next page load. Class names keep lightningcss's `<hash>_<local>`
 * pattern, the one the renderer's style elements expect.
 *
 * A stylesheet that references a relative `url()` would need package assets
 * under `src/client/assets/` with a `./assets/*` export; dsh-vault has none
 * (its glyphs are inline SVG), so stylesheet text is emitted verbatim.
 *
 * The config deliberately imports nothing from the harness monorepo: the
 * package must build from a standalone checkout, an npm tarball, or a
 * `github:` install where no sibling repository exists.
 */
import { fileURLToPath } from 'node:url'
import { dirname, relative, resolve } from 'node:path'
import { existsSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { transform } from 'lightningcss'

/** Package id: the module-table key, and the `data-plugin` owner of its styles. */
const PACKAGE_ID = 'dsh-vault'

/**
 * Browser platform modules: the shared shell table (`packages/client/web/src/platform.ts`)
 * plus any explicit `dsh.client.external` request. Everything else is inlined,
 * or rejected by the purity gate below.
 */
const PLATFORM_MODULES = [
  'react',
  'react/jsx-runtime',
  'react-dom',
  'react-dom/client',
  '@deepseek-ai/cordis',
  'zod',
  '@tanstack/react-virtual',
  '@deepseek-ai/dsh-client-store',
  '@deepseek-ai/dsh-client-ui-slots',
  '@deepseek-ai/dsh-client-ui-primitives',
  '@deepseek-ai/dsh-client-ui-dockkit',
]

/** Virtual-id wrapper keeping module CSS away from tsdown's own css pipeline. */
const CSS_VIRTUAL_PREFIX = '\0dsh-css:'
const GLOBAL_CSS_VIRTUAL_PREFIX = '\0dsh-global-css:'
const CSS_VIRTUAL_SUFFIX = '.mjs'
/** Marker the output footer carries so the render pass can inject `meta` in place. */
const STYLES_MARKER = '/*__dshChunkStyles_5f8e2c1a__*/'

/**
 * Repository root for sourcemap path rewriting. A build inside the harness
 * monorepo maps sources back to the dsh-vault tree; a standalone build (npm
 * pack, `github:` install) has no sibling checkout, so paths pass through.
 */
const REPOSITORY_ROOT = fileURLToPath(new URL('../deepseek-harness', import.meta.url))
const HAS_SIBLING_REPO = existsSync(REPOSITORY_ROOT)
const PACKAGE_ROOT = dirname(fileURLToPath(import.meta.url))

/** One compiled stylesheet retained until the renderer asks for its text. */
interface CompiledStyle {
  /** Stylesheet path within this package, the metadata record key. */
  readonly path: string
  /** JavaScript expression producing the CSS text from the style context. */
  readonly expression: string
}

/** Stylesheet records keyed by the module id that produced them. */
const styles = new Map<string, CompiledStyle>()

/** Record one compiled stylesheet against its module. */
function registerStyle(moduleId: string, style: CompiledStyle): void {
  styles.set(moduleId, style)
}

/** Stylesheets of one rendered chunk, deduplicated by path, in module order. */
function chunkStyles(chunk: { modules?: Record<string, unknown> }): CompiledStyle[] {
  const byPath = new Map<string, CompiledStyle>()
  for (const moduleId of Object.keys(chunk.modules ?? {})) {
    const style = styles.get(moduleId)
    if (style !== undefined && !byPath.has(style.path)) byPath.set(style.path, style)
  }
  return [...byPath.values()]
}

/** Stylesheet path relative to the package root, normalized to browser separators. */
function stylePath(fileId: string): string {
  return relative(PACKAGE_ROOT, fileId).split('\\').join('/')
}

export default {
  name: 'dsh-vault/client',
  entry: { client: 'src/client/index.ts' },
  outDir: 'lib',
  format: 'cjs',
  platform: 'browser',
  dts: false,
  sourcemap: true,
  clean: false,
  // Compress the text while identifiers stay readable: the artifact ships to
  // browsers, but a Remote gateway method's parameter names must survive.
  minify: { compress: false, mangle: false },
  // A platform specifier stays a `require` the shell answers; everything else
  // is inlined, because a `require()` the module table cannot answer is a
  // guaranteed runtime throw.
  deps: {
    neverBundle: (specifier: string) => PLATFORM_MODULES.includes(specifier),
    alwaysBundle: (specifier: string) => !PLATFORM_MODULES.includes(specifier),
  },
  define: {
    'process.env.NODE_ENV': JSON.stringify(process.env.NODE_ENV ?? 'production'),
    'import.meta.env.MODE': JSON.stringify(process.env.NODE_ENV ?? 'production'),
    'import.meta.env': JSON.stringify({ MODE: process.env.NODE_ENV ?? 'production' }),
  },
  plugins: [{
    // Bundle purity gate: a value import of another DSH plugin would either
    // duplicate a runtime instance or require a module-table key the shell
    // cannot answer. Type-only imports are erased before this gate.
    name: 'dsh-vault-bundle-purity',
    resolveId(source: string) {
      if (!source.startsWith('@deepseek-ai/')) return null
      if (PLATFORM_MODULES.includes(source)) return null
      throw new Error(`dsh-vault client bundle purity: "${source}" is neither a platform module nor inline-safe; `
        + 'cross-plugin value imports are forbidden — collaborate through cordis services instead')
    },
  }, {
    name: 'dsh-vault-style-factory',
    renderChunk(code: string, chunk: { modules?: Record<string, unknown> }) {
      const first = code.indexOf(STYLES_MARKER)
      if (first < 0 || code.indexOf(STYLES_MARKER, first + STYLES_MARKER.length) !== -1) {
        throw new Error('dsh-vault client bundle: missing or repeated style factory marker')
      }
      const styles = chunkStyles(chunk)
      const meta = styles.length === 0
        ? ''
        : `, meta: () => ({ stylesheets: {${styles.map(style =>
          `${JSON.stringify(style.path)}: { text: (context) => ${style.expression} }`).join(',')}} })`
      // `map: null` declares the code change as source-free: the marker sits
      // after the last mapped statement, so no source mapping moves.
      return { code: code.slice(0, first) + meta + code.slice(first + STYLES_MARKER.length), map: null }
    },
  }, {
    name: 'dsh-vault-css-modules',
    resolveId(source: string, importer: string | undefined) {
      if (!source.endsWith('.module.css')) return null
      const abs = importer !== undefined ? resolve(dirname(importer), source) : source
      return CSS_VIRTUAL_PREFIX + abs + CSS_VIRTUAL_SUFFIX
    },
    async load(virtualId: string) {
      if (!virtualId.startsWith(CSS_VIRTUAL_PREFIX)) return null
      const fileId = virtualId.slice(CSS_VIRTUAL_PREFIX.length, -CSS_VIRTUAL_SUFFIX.length)
      // The virtual id otherwise hides the physical stylesheet from the watch graph.
      this.addWatchFile(fileId)
      const { code, exports: cssExports } = transform({
        filename: fileId,
        code: await readFile(fileId),
        cssModules: { pattern: '[hash]_[local]' },
        minify: true,
      })
      const classMap: Record<string, string> = {}
      for (const [local, exp] of Object.entries(cssExports ?? {})) classMap[local] = exp.name
      registerStyle(virtualId, { path: stylePath(fileId), expression: JSON.stringify(code.toString()) })
      return { code: `export default ${JSON.stringify(classMap)};`, moduleSideEffects: 'no-treeshake' }
    },
  }, {
    name: 'dsh-vault-css-global',
    resolveId(source: string, importer: string | undefined) {
      if (!source.endsWith('.css') || source.endsWith('.module.css')) return null
      const abs = importer !== undefined ? resolve(dirname(importer), source) : source
      return GLOBAL_CSS_VIRTUAL_PREFIX + abs + CSS_VIRTUAL_SUFFIX
    },
    async load(virtualId: string) {
      if (!virtualId.startsWith(GLOBAL_CSS_VIRTUAL_PREFIX)) return null
      const fileId = virtualId.slice(GLOBAL_CSS_VIRTUAL_PREFIX.length, -CSS_VIRTUAL_SUFFIX.length)
      this.addWatchFile(fileId)
      const { code } = transform({ filename: fileId, code: await readFile(fileId), minify: true })
      registerStyle(virtualId, { path: stylePath(fileId), expression: JSON.stringify(code.toString()) })
      return { code: 'export {};', moduleSideEffects: 'no-treeshake' }
    },
  }],
  outputOptions: {
    entryFileNames: 'client.js',
    chunkFileNames: 'client.[name].js',
    banner: `window.__ModuleLoader__.load({ id: ${JSON.stringify(PACKAGE_ID)}, factory: (require) => {`,
    footer: `return module.exports; }${STYLES_MARKER} });`,
    intro: 'var module = { exports: {} }; var exports = module.exports;',
    sourcemapPathTransform(source: string, sourcemapPath: string) {
      if (!source.startsWith('.')) return source
      if (!HAS_SIBLING_REPO) return source
      const physical = resolve(dirname(sourcemapPath), source)
      const repositoryPath = relative(REPOSITORY_ROOT, physical).split('\\').join('/')
      return repositoryPath.startsWith('dsh-vault/') ? `../../../${repositoryPath}` : source
    },
  },
}
