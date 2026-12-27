const t = require('node:test'),
  a = require('node:assert/strict'),
  p = require('path');
const A = require('../scripts/windows-asar.cjs'),
  S = require('../scripts/windows-sign.cjs');
const C = require('../scripts/config.cjs');
const { createWindowsPlan, configBinding } = require('../scripts/windows-release.cjs');
const base = {
  version: '0.3.41',
  channel: 'latest',
  windowsLayout: 'asar-v1',
  studioCommit: 'a'.repeat(40),
  engineCommit: 'b'.repeat(40),
  engineVersion: '3.3.34-beta.16',
  workspace: p.join(require('os').tmpdir(), 'asar-studio'),
  outputDir: p.join(require('os').tmpdir(), 'asar-output'),
  releaseNotesFile: __filename,
  otaNotesFile: __filename,
};
t.test('ASAR mode is explicit, changes the signing journal binding, and keeps legacy inputs separate', () => {
  a.equal(createWindowsPlan(C.normalizeConfig(base)).windowsLayout, 'asar-v1');
  a.notEqual(configBinding(base), configBinding({ ...base, windowsLayout: 'compact-v1' }));
  a.throws(() => C.normalizeConfig({ ...base, channel: 'beta' }));
  a.throws(() => A.preflight(base, {}));
});
t.test('all native modules and their sidecars stay physical', () => {
  for (const file of [
    'frames/index.mjs',
    'node_modules/abc/thing.node',
    'z/bin/abc.exe',
    'x/native/bin/win-x64/dsh.json',
    'x/test.dll',
    'assets/a.exe.config',
    'x/prebuilt/code.bin',
  ])
    a(A.outside(file), file);
  for (const file of [
    'node_modules/abc/lib/index.js',
    'node_modules/abc/package.json',
    'studio-runtime.json',
    'LICENSE',
  ])
    a(!A.outside(file), file);
});
t.test(
  'reviewed Microsoft dual signature requires exact path, binary, both digests and matching certificates',
  () => {
    const file =
      'node_modules/@deepseek-ai/dsh/node_modules/@deepseek-ai/dsh-cua-windows/native/bin/win-x64/System.ComponentModel.Annotations.dll';
    const [publisherName, h] = require('../assets/dsh-windows-vendors.json')[file];
    const v = {
      publisherName,
      signerThumbprint: '5EAD300DC7E4D637948ECB0ED829A072BD152E17',
      timestampThumbprint: '6BE5914194CE7F4A034EA03FF3CC52CA48D295A1',
      signTool: { signatureCount: 2 },
    };
    const algs = ['sha1', 'sha256'];
    for (const root of ['resources/dsh/', 'resources/app.asar.unpacked/dsh/']) {
      const f = p.resolve(root + file);
      a(S.reviewedDualSignature(f, h, v, algs));
      a(!S.reviewedDualSignature(f + '2', h, v, algs));
      a(!S.reviewedDualSignature(f, '0'.repeat(64), v, algs));
      a(!S.reviewedDualSignature(f, h, v, ['sha1', 'sha1']));
      a(!S.reviewedDualSignature(f, h, { ...v, timestampThumbprint: null }, algs));
      a(!S.pinnedDshVendor(f, h, publisherName, false));
    }
  },
);

t.test('Windows-only runs render no Apple job and never change the two-platform default', () => {
  const { renderWorkflow } = require('../scripts/render-workflow.cjs');
  const w = renderWorkflow({ ...base, windowsOnly: true });
  a.match(w, /build-windows:/);
  a.doesNotMatch(w, /build-macos:|macos-15/);
  a.match(renderWorkflow(base), /build-macos:/);
  a.throws(() => C.normalizeConfig({ ...base, windowsOnly: 'false' }));
  a.throws(() => C.normalizeConfig({ ...base, windowsLayout: undefined, reuseSignedInner: true }));
});
t.test('runtime is pinned to the selected source and preserves channel feature settings', (t) => {
  const fs = require('fs'),
    dir = fs.mkdtempSync(p.join(require('os').tmpdir(), 'win-runtime-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const desktop = p.join(dir, 'packages/desktop');
  fs.mkdirSync(desktop, { recursive: true });
  const runtime = p.join(desktop, 'dsh-runtime.mjs');
  fs.writeFileSync(runtime, 'studioDshLayout === "asar-v1" && ELECTRON_RUN_AS_NODE');
  const cfg = { ...base, workspace: dir };
  for (const studioFeatures of [undefined, { computerUse: true, cloud: false, feishuAssistant: false }]) {
    fs.writeFileSync(p.join(desktop, 'package.json'), JSON.stringify({ studioFeatures }));
    const pkg = { studioRevision: cfg.studioCommit, version: cfg.version, studioFeatures };
    const entry = { file: 'dsh-runtime.mjs', sha256: S.hashFile(runtime) };
    const check = (patch = {}, file = entry) =>
      A.verifySource(cfg, { packageJson: { ...pkg, ...patch }, files: [file] });
    a.equal(check().runtimeSha256, entry.sha256);
    a.throws(() => check({ studioRevision: 'local-test' }));
    a.throws(() => check({ studioFeatures: { computerUse: false } }));
    a.throws(() => check({ studioDshSource: {} }));
    a.throws(() => check({}, { ...entry, sha256: '0'.repeat(64) }));
  }
});

t.test('strict budget defaults to three and allows at most two distinct additional PE files', () => {
  const cfg = { ...base, reuseSignedInner: true };
  const item = (file) => ({ file, sha256: 'b'.repeat(64) });
  const plan = (windowsPaidInner) => createWindowsPlan(C.normalizeConfig({ ...cfg, windowsPaidInner }));
  a.equal(plan(undefined).maxNewSignatures, 3);
  a.equal(plan([item('engine.exe'), item('window.exe')]).maxNewSignatures, 5);
  for (const files of [
    ['a.exe', 'b.exe', 'c.exe'],
    ['a.exe', 'a.exe'],
    ['DFCode.exe'],
    ['../other.dll'],
    ['resources/dsh/node.exe'],
  ]) {
    a.throws(() => plan(files.map(item)));
  }
  a.throws(() => plan([{ file: 'app.exe', sha256: 'bad' }]));
});
