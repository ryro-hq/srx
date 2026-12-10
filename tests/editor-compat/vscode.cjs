'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const { createRequire } = require('node:module');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { formatCli, matchesDiagnostic, position, withProject } = require('./support.cjs');

const version = '1.90.2';

async function launch() {
  assert(process.env.SRX_BIN, 'SRX_BIN must point to the candidate');
  const checkout = process.cwd();
  const requireClient = createRequire(path.join(checkout, 'package.json'));
  const { runTests } = requireClient('@vscode/test-electron');
  await withProject('srx-vscode-compat-', async (project, cases, temp) => {
    await fs.mkdir(path.join(project, '.vscode'));
    await fs.writeFile(path.join(project, '.vscode/settings.json'), JSON.stringify({
      'syrox.serverPath': process.env.SRX_BIN,
    }));
    await runTests({
      version,
      vscodeExecutablePath: process.env.VSCODE_TEST_EXECUTABLE,
      extensionDevelopmentPath: checkout,
      extensionTestsPath: __filename,
      extensionTestsEnv: {
        SRX_LSP_CASE: JSON.stringify(cases),
        SRX_LSP_FORMATTED: formatCli(path.join(project, 'main.srx')),
      },
      launchArgs: [project, '--disable-gpu',
        '--user-data-dir', path.join(temp, 'user'), '--extensions-dir', path.join(temp, 'extensions')],
    });
  });
}

async function waitFor(probe, description) {
  const deadline = Date.now() + 15000;
  do {
    const result = await probe();
    if (result) return result;
    await delay(100);
  } while (Date.now() < deadline);
  assert.fail(description);
}

async function run() {
  const vscode = require('vscode');
  assert.equal(vscode.version, version, 'unexpected Extension Host version');
  const cases = JSON.parse(process.env.SRX_LSP_CASE);
  const workspace = vscode.workspace.workspaceFolders[0].uri;
  const uri = vscode.Uri.joinPath(workspace, 'main.srx');
  const document = await vscode.workspace.openTextDocument(uri);
  assert.equal(document.languageId, 'syrox');
  const editor = await vscode.window.showTextDocument(document);
  await vscode.extensions.getExtension('ryro-hq.syrox').activate();
  const text = document.getText();
  const at = marker => {
    const { line, character } = position(text, marker);
    return new vscode.Position(line, character);
  };
  const query = (command, marker) => vscode.commands.executeCommand(command, uri, at(marker));
  await waitFor(async () => {
    const result = await query('vscode.executeCompletionItemProvider', cases.completion);
    return cases.completion.labels.every(label => result?.items.some(item =>
      (item.label.label ?? item.label) === label
      && (!cases.completion.detail || item.detail?.includes(cases.completion.detail))));
  }, 'missing typed field completions');

  const definition = async marker => {
    const [result] = await query('vscode.executeDefinitionProvider', marker);
    assert(result, `missing definition: ${marker.needle}`);
    return { uri: result.targetUri ?? result.uri, range: result.targetSelectionRange ?? result.range };
  };
  const target = await definition(cases.definition);
  assert.equal(target.uri.scheme, 'file');
  assert.equal(path.normalize(target.uri.fsPath), path.resolve(workspace.fsPath, cases.definition.file));
  if (cases.definition.declaration) {
    const source = await vscode.workspace.openTextDocument(target.uri);
    assert.equal(source.getText(target.range), cases.definition.declaration);
  }
  const hovers = await query('vscode.executeHoverProvider', cases.hover);
  assert(hovers.some(hover => hover.contents.some(content => (content.value ?? content).includes(cases.hover.text))));
  const { uri: virtual } = await definition(cases.virtualSource);
  assert.equal(virtual.scheme, 'syrox-source');
  assert((await vscode.workspace.openTextDocument(virtual)).getText().includes(cases.virtualSource.text));

  const diagnostics = () => vscode.languages.getDiagnostics(uri).filter(item => item.source === 'syrox');
  assert.deepEqual(diagnostics(), []);
  for (const expected of [cases.diagnostic, ...(cases.additionalDiagnostics ?? [])]) {
    const start = at({ needle: expected.before, offset: 0 });
    const replace = (oldText, newText) => editor.edit(edit =>
      edit.replace(new vscode.Range(start, start.translate(0, oldText.length)), newText));
    assert(await replace(expected.before, expected.after));
    await waitFor(() => diagnostics().some(item => matchesDiagnostic(item, expected)),
      `missing semantic diagnostic: ${expected.text}`);
    assert(await replace(expected.after, expected.before));
    await waitFor(() => diagnostics().length === 0, 'stale diagnostic');
  }

  const format = () => vscode.commands.executeCommand('vscode.executeFormatDocumentProvider', uri, { tabSize: 4, insertSpaces: true });
  const edits = await format();
  assert(edits?.length, 'missing document formatting edit');
  assert(await editor.edit(edit => edits.forEach(change => edit.replace(change.range, change.newText))));
  assert(document.getText().split('\n').includes(cases.formattedLine));
  assert.equal(document.getText(), process.env.SRX_LSP_FORMATTED, 'formatting must match srx fmt');
  assert.equal((await format())?.length ?? 0, 0, 'formatting must be idempotent');
  console.log(`VS Code Extension Host (${cases.catalog ? 'catalog' : 'local'}): diagnostics, completion, hover, navigation, formatting and virtual std passed`);
}

module.exports = { run };
if (require.main === module) launch().catch(error => { console.error(error); process.exitCode = 1; });
