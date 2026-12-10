import { strict as assert } from 'node:assert'
import { readFile, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { matchesDiagnostic, position, withProject } from './support.cjs'

// Exercise the plugin's public tools with a real srx subprocess; the client
// repository's test:host separately checks registration in the packaged host.
const { default: plugin } = await import(pathToFileURL(resolve('index.ts')).href)
assert(process.env.SRX_BIN, 'SRX_BIN must point to the candidate')
process.env.SYROX_LSP_BIN = process.env.SRX_BIN

await withProject('srx-opencode-compat-', async (root, cases) => {
  const tools = new Map()
  const close = await plugin.setup({
    location: { directory: root },
    tool: { transform: callback => callback({
      namespace() {},
      add(tool) { tools.set(tool.name, tool) },
      get() {},
    }) },
  })
  const context = { signal: AbortSignal.timeout(30_000) }
  const path = 'main.srx'
  const file = join(root, path)
  const text = await readFile(file, 'utf8')
  const call = async (name, input) => JSON.parse((await tools.get(name).execute(input, context)).content)
  const at = marker => {
    const { line, character } = position(text, marker)
    return { path, line: line + 1, character: character + 1 }
  }
  try {
    assert.deepEqual(await call('diagnostics', { path }), [])
    const completion = await call('completion', at(cases.completion))
    for (const label of cases.completion.labels) {
      assert(completion.items.some(item => item.label === label
        && (!cases.completion.detail || item.detail?.includes(cases.completion.detail))), `missing completion: ${label}`)
    }
    const definition = await call('definition', at(cases.definition))
    assert.equal(new URL(definition.uri).href, pathToFileURL(join(root, cases.definition.file)).href)
    if (cases.definition.declaration) {
      const { start, end } = definition.range
      const target = (await readFile(new URL(definition.uri), 'utf8')).split('\n')
      assert.equal(start.line, end.line)
      assert.equal(target[start.line].slice(start.character, end.character), cases.definition.declaration)
    }
    const hover = await call('hover', at(cases.hover))
    assert(hover.contents.value.includes(cases.hover.text), JSON.stringify(hover))
    const virtual = await call('definition', at(cases.virtualSource))
    assert.match(virtual.uri, /^syrox-source:/)
    assert((await call('source', { uri: virtual.uri })).text.includes(cases.virtualSource.text))

    for (const expected of [cases.diagnostic, ...(cases.additionalDiagnostics ?? [])]) {
      const edited = text.replace(expected.before, expected.after)
      assert.notEqual(text, edited, `missing fixture edit: ${expected.before}`)
      await writeFile(file, edited)
      const diagnostics = await call('diagnostics', { path })
      assert(diagnostics.some(item => matchesDiagnostic(item, expected)), JSON.stringify(diagnostics))
      await writeFile(file, text)
      assert.deepEqual(await call('diagnostics', { path }), [])
    }
    console.log(`OpenCode tools (${cases.catalog ? 'catalog' : 'local'}): diagnostics, completion, hover, navigation and virtual std passed`)
  } finally {
    close()
  }
})
