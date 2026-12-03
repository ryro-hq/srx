import { strict as assert } from 'node:assert'
import { execFile } from 'node:child_process'
import { readFile, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { formatCli, withProject } from './support.cjs'

// Exercise OpenCode's actual write tool and formatter, without credentials or
// a model service. The local endpoint always requests the same write.
await withProject('srx-opencode-format-', async (root, cases, temp) => {
  const file = join(root, 'main.srx')
  const input = await readFile(file, 'utf8')
  const expected = formatCli(file)
  assert.notEqual(input, expected, 'fixture must need formatting')
  let toolSent = false
  const server = createServer(async (request, response) => {
    let body = ''
    for await (const chunk of request) body += chunk
    if (request.method !== 'POST' || request.url !== '/v1/chat/completions') {
      response.writeHead(404).end()
      return
    }
    const prompt = JSON.parse(body)
    const send = (delta, finish_reason) => response.write(`data: ${JSON.stringify({
      id: 'fixture', object: 'chat.completion.chunk', created: 0, model: 'fixture',
      choices: [{ index: 0, delta, finish_reason }],
    })}\n\n`)
    response.writeHead(200, { 'Content-Type': 'text/event-stream' })
    if (!toolSent && prompt.tools?.some(item => item.function?.name === 'write')) {
      toolSent = true
      send({
        role: 'assistant',
        tool_calls: [{
          index: 0, id: 'call_write_fixture', type: 'function',
          function: { name: 'write', arguments: JSON.stringify({ path: 'main.srx', content: input }) },
        }],
      }, null)
      send({}, 'tool_calls')
    } else {
      send({ role: 'assistant', content: 'Done.' }, null)
      send({}, 'stop')
    }
    response.end('data: [DONE]\n\n')
  })
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  try {
    const run = promisify(execFile)
    await run('git', ['init', '--quiet'], { cwd: root, timeout: 5000 })
    await writeFile(join(root, 'opencode.json'), JSON.stringify({
      formatter: { srx: { command: [process.env.SRX_BIN, 'fmt', '--write', '$FILE'], extensions: ['.srx'] } },
      permissions: [{ action: 'edit', resource: 'main.srx', effect: 'allow' }],
      providers: {
        fixture: {
          name: 'Formatter test',
          package: '@opencode/ai/providers/openai-compatible',
          env: ['SRX_FORMATTER_TEST_KEY'],
          settings: { baseURL: `http://127.0.0.1:${server.address().port}/v1` },
          models: { fixture: {} },
        },
      },
    }))
    const execution = run(process.env.OPENCODE_BIN ?? 'opencode', [
      'run', '--standalone', '--model', 'fixture/fixture', '--format', 'json', '--print-logs',
      'Write the test fixture using the write tool.',
    ], {
      cwd: root,
      env: {
        PATH: process.env.PATH,
        LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH,
        HOME: temp,
        TMPDIR: temp,
        OPENCODE_DB: ':memory:',
        OPENCODE_DISABLE_MODELS_FETCH: '1',
        OPENCODE_DISABLE_FFF: '1',
        OPENCODE_DISABLE_FILEWATCHER: '1',
        SRX_FORMATTER_TEST_KEY: 'local-fixture',
      },
      timeout: 30_000,
    })
    // Non-TTY invocations read stdin to EOF before submitting the prompt.
    execution.child.stdin.end()
    const { stdout, stderr } = await execution
    assert(toolSent, `OpenCode did not request the fixture response\n${stdout}\n${stderr}`)
    assert.equal(await readFile(file, 'utf8'), expected, `OpenCode did not apply srx fmt\n${stdout}\n${stderr}`)
    console.log(`OpenCode host (${cases.catalog ? 'catalog' : 'local'}): formatted a real write tool edit with srx fmt`)
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
})
