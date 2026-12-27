'use strict';
const fs = require('node:fs'),
  p = require('node:path'),
  os = require('node:os'),
  assert = require('node:assert/strict'),
  test = require('node:test');
const { omission, prepareCompact } = require('../scripts/windows-compact.cjs');
const { inventoryTree } = require('../scripts/windows-payload.cjs');
const { normalizeConfig } = require('../scripts/config.cjs');
const { verifyInstaller } = require('../scripts/windows-nsis-layout.cjs');
const prefix = 'resources/dsh/node_modules/@deepseek-ai/dsh/';
const cfg = {
  version: '0.3.41',
  channel: 'latest',
  windowsLayout: 'asar-v1',
  studioCommit: 'a'.repeat(40),
  engineCommit: 'b'.repeat(40),
  engineVersion: '3.3.34-beta.16',
  workspace: p.join(os.tmpdir(), 'compact-studio'),
  outputDir: p.join(os.tmpdir(), 'compact-output'),
  releaseNotesFile: p.join(os.tmpdir(), 'compact-notes'),
  otaNotesFile: p.join(os.tmpdir(), 'compact-ota'),
};
test('ASAR supports stable and beta while requiring explicit matching channels', () => {
  assert.equal(normalizeConfig(cfg).windowsLayout, 'asar-v1');
  assert.equal(normalizeConfig({ ...cfg, channel: 'beta', version: '0.3.41-beta.1' }).windowsLayout, 'asar-v1');
  const { windowsLayout, ...standard } = cfg;
  assert.equal(normalizeConfig(standard).windowsLayout, undefined);
  for (const patch of [
    { windowsLayout: 'x' },
    { windowsLayout: null },
    { channel: 'beta' },
    { brand: 'sayreason' },
    { environment: 'staging' },
  ])
    assert.throws(() => normalizeConfig({ ...cfg, ...patch }));
});
test('retain runtime, license and policy files', () => {
  for (const file of [
    'lib/bin.js',
    'src/runtime.ts',
    'assets/a.map',
    'docs/COPYING.md',
    'docs/license.md',
    'LICENSE',
    'node_modules/a/skills/SKILL.md',
    'node_modules/another/types.ts',
    'node_modules/node-pty/prebuilds/win32-x64/conpty.node',
    'node_modules/@deepseek-ai/dsh-cua/src/test.d.ts',
    'node_modules/@deepseek-ai/dsh-app-cast/src/a.js.map',
    'node_modules/@deepseek-ai/dsh-cua/assets/computer-use.md',
    'docs/unknown.dat',
    'lib/plugin.wasm',
    'x.dll',
    'lib/important.json',
  ])
    assert.equal(omission(prefix + file), undefined, file);
  for (const file of [
    'app.asar',
    'resources/dsh/frames/x.js.map',
    'resources/engine/index.d.ts',
    'resources/dsh/node.exe',
  ])
    assert.equal(omission(file), undefined);
  for (const file of [
    'lib/foo.js.map',
    'lib/foo.d.cts',
    'lib/foo.d.mts',
    'lib/foo.d.ts',
    'lib/foo.d.ts.map',
    'node_modules/ajv/lib/a.ts',
    'node_modules/zod/src/index.ts',
    'node_modules/node-pty/prebuilds/win32-x64/conpty.pdb',
    'docs/manual.md',
  ])
    assert(omission(prefix + file), file);
});
function fixture(t) {
  const dir = fs.mkdtempSync(p.join(os.tmpdir(), 'compact-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const src = p.join(dir, 'src'),
    work = p.join(dir, 'work');
  function put(file, content) {
    const dst = p.join(src, prefix + file);
    fs.mkdirSync(p.dirname(dst), { recursive: true });
    fs.writeFileSync(dst, content);
  }
  put('lib/bin.js', 'entry');
  put('lib/bin.js.map', 'data');
  put('LICENSE', 'keep');
  const input = {
    payloadRoot: src,
    report: {
      passed: true,
      buildInfo: {
        computerUse: {
          dsh: { target: 'win32-x64', version: '0.3.0-rc.4', commit: '22a53e17f6b4c38096bfa655da76c46f2f9887b3' },
        },
      },
      payload: { files: inventoryTree(src) },
    },
  };
  return { src, work, input, put };
}
test('deterministic filtered copy, original preserved, refuse drift on resume', (t) => {
  const { src, work, input } = fixture(t),
    out = prepareCompact(cfg, input, work);
  assert.equal(out.receipt.droppedFiles, 1);
  assert.equal(out.receipt.outputFiles, 2);
  assert.deepEqual(inventoryTree(src), input.report.payload.files);
  assert.deepEqual(prepareCompact(cfg, input, work, out.receipt).receipt, out.receipt);
  assert.throws(() => prepareCompact(cfg, input, work), /incomplete/);
  fs.writeFileSync(p.join(out.input.payloadRoot, prefix + 'lib/bin.js'), 'changed');
  assert.throws(() => prepareCompact(cfg, input, work, out.receipt), /Unexpected compact/);
});
test('reject tampered input, unrecognized DSH and a disguised executable before signing', (t) => {
  const { src, work, input, put } = fixture(t);
  assert.throws(() => prepareCompact({ ...cfg, channel: 'unknown' }, input, work));
  put('docs/extra.md', 'MZ');
  assert.throws(() => prepareCompact(cfg, input, work), /differs/);
  input.report.payload.files = inventoryTree(src);
  assert.throws(() => prepareCompact(cfg, input, work), /Truncated DOS/);
  input.report.buildInfo.computerUse.dsh.version = 'changed';
  assert.throws(() => prepareCompact(cfg, input, work), /Unreviewed/);
});
test('reject non NSIS, no substitute for the original signer', () =>
  assert.throws(() => verifyInstaller(__filename)));
