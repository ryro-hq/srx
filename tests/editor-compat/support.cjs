'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const { execFileSync } = require('node:child_process');
const { tmpdir } = require('node:os');
const path = require('node:path');

async function prepare(root, temp) {
  const fixture = process.env.SRX_LSP_FIXTURE;
  assert(fixture, 'SRX_LSP_FIXTURE must point to the shared editor fixture');
  const cases = JSON.parse(await fs.readFile(path.join(fixture, 'case.json'), 'utf8'));
  await fs.cp(path.join(fixture, 'project'), root, { recursive: true });
  if (cases.catalog) {
    await fs.cp(path.join(fixture, 'srx-pkgs'), path.join(temp, 'srx-pkgs'), { recursive: true });
  }
  return cases;
}

async function withProject(prefix, run) {
  const temp = await fs.mkdtemp(path.join(tmpdir(), prefix));
  try {
    const project = path.join(temp, 'project');
    const cases = await prepare(project, temp);
    await run(project, cases, temp);
  } finally {
    await fs.rm(temp, { recursive: true, force: true });
  }
}

function position(text, { needle, offset }) {
  const start = text.indexOf(needle);
  assert.notEqual(start, -1, `missing fixture marker: ${needle}`);
  const before = text.slice(0, start + offset).split('\n');
  return { line: before.length - 1, character: before.at(-1).length };
}

function formatCli(file) {
  return execFileSync(process.env.SRX_BIN, ['fmt', file], { encoding: 'utf8', timeout: 5000 });
}

function matchesDiagnostic(item, expected) {
  return item.code === 'srx.type-check' && item.message.includes(expected.text)
    && (!expected.hint || item.message.includes(expected.hint));
}

module.exports = { formatCli, matchesDiagnostic, position, withProject };
