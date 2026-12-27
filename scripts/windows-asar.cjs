'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  assert = require('node:assert/strict');
const { createHash } = require('node:crypto'),
  { createRequire } = require('node:module'),
  { Readable } = require('node:stream');
const I = require('./windows-payload.cjs');
const { hashFile } = require('./io.cjs');
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const byName = (a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0);
function readers(cfg) {
  const desktop = createRequire(path.resolve(cfg.workspace, 'packages/desktop/package.json'));
  const eb = createRequire(desktop.resolve('electron-builder/package.json'));
  const dep = createRequire(eb.resolve('app-builder-lib/package.json'));
  assert.equal(dep('app-builder-lib/package.json').version, '26.15.3');
  return { asar: dep('@electron/asar'), resedit: dep('resedit') };
}
function outside(file) {
  return (
    /\.(?:exe|node|dll|config)$/i.test(file) ||
    file.includes('/native/bin/') ||
    file.startsWith('frames/') ||
    file.includes('/prebuilds/') ||
    file.includes('/third_party/conpty/') ||
    file.includes('/prebuilt/')
  );
}
// Use the same resedit library as electron-builder. Only the app.asar header
// hash changes. Work on the unsigned builder output BEFORE signing the app.
function seal(resedit, exe, originalHash, newHash) {
  assert(!I.inspectPe(exe).signed, 'Do not repackage a signed main executable');
  const pe = resedit.NtExecutable.from(fs.readFileSync(exe));
  const resources = resedit.NtExecutableResource.from(pe);
  const entries = resources.entries.filter((x) => x.type === 'INTEGRITY' && x.id === 'ELECTRONASAR');
  assert.equal(entries.length, 1);
  const rows = JSON.parse(Buffer.from(entries[0].bin).toString());
  const app = rows.filter((x) => x.file.replaceAll('\\', '/') === 'resources/app.asar');
  assert.equal(app.length, 1);
  assert.equal(app[0].alg, 'SHA256');
  assert.equal(app[0].value, originalHash);
  app[0].value = newHash;
  entries[0].bin = Buffer.from(JSON.stringify(rows));
  resources.outputResource(pe);
  return Buffer.from(pe.generate());
}
function verifySource(cfg, original) {
  const src = path.join(cfg.workspace, 'packages/desktop/dsh-runtime.mjs');
  const runtime = original.files.find((x) => x.file === 'dsh-runtime.mjs');
  const pkg = original.packageJson;
  assert.equal(pkg.studioRevision, cfg.studioCommit);
  assert.equal(pkg.version, cfg.version);
  assert.equal(pkg.studioDshLayout, undefined);
  assert.equal(pkg.studioDshSource, undefined);
  assert.deepEqual(
    pkg.studioFeatures,
    JSON.parse(fs.readFileSync(path.join(cfg.workspace, 'packages/desktop/package.json'), 'utf8')).studioFeatures,
  );
  assert(
    runtime && !runtime.unpacked && runtime.sha256 === hashFile(src),
    'Packaged DSH runtime differs from source',
  );
  const code = fs.readFileSync(src, 'utf8');
  assert(
    code.includes('studioDshLayout') && code.includes('"asar-v1"') && code.includes('ELECTRON_RUN_AS_NODE'),
    'Studio does not support ASAR',
  );
  return { studioCommit: cfg.studioCommit, engineCommit: cfg.engineCommit, runtimeSha256: runtime.sha256 };
}
function selection(cfg, root) {
  assert.equal(cfg.windowsLayout, 'asar-v1');
  const src = path.join(root, 'resources/app.asar');
  const original = I.verifyAsar(src);
  const provenance = verifySource(cfg, original);
  const metadata = Buffer.from(
    JSON.stringify({ ...original.packageJson, studioDshLayout: 'asar-v1' }, null, 2) + '\n',
  );
  const originalBytes = fs.readFileSync(src),
    offset = 8 + originalBytes.readUInt32LE(4);
  const tree = JSON.parse(originalBytes.subarray(16, 16 + originalBytes.readUInt32LE(12))).files;
  const streams = [],
    expected = [],
    kept = [];
  function append(file, unpacked, stat, sha256, streamGenerator) {
    I.safeName(file);
    streams.push({ path: file, type: 'file', stat, unpacked, streamGenerator });
    expected.push({ file, size: stat.size, sha256, unpacked });
  }
  for (const f of original.files) {
    let node = { files: tree };
    for (const key of f.file.split('/')) node = node.files[key];
    const content =
      f.file === 'package.json'
        ? metadata
        : f.unpacked
          ? fs.readFileSync(path.join(src + '.unpacked', f.file))
          : originalBytes.subarray(offset + Number(node.offset), offset + Number(node.offset) + node.size);
    append(
      f.file,
      f.unpacked,
      { size: content.length, mode: node.executable ? 0o755 : 0o644 },
      hash(content),
      () => Readable.from([content]),
    );
  }
  const source = I.inventoryTree(root);
  const dshPrefix = 'resources/dsh/';
  for (const f of source) {
    if (
      f.file === 'DFCode.exe' ||
      f.file === 'resources/app.asar' ||
      f.file.startsWith('resources/app.asar.unpacked/')
    )
      continue;
    if (!f.file.startsWith(dshPrefix)) {
      kept.push(f);
      continue;
    }
    let sub = f.file.slice(dshPrefix.length);
    if (sub === 'node.exe') continue;
    const p = path.join(root, f.file),
      unpacked = outside(sub);
    if (!unpacked) assert(!I.inspectPe(p), 'Cannot seal a PE inside ASAR: ' + sub);
    if (sub === 'studio-runtime.json') {
      const desc = JSON.parse(fs.readFileSync(p, 'utf8'));
      assert(desc.target === 'win32-x64' && desc.version === '0.3.0-rc.4');
      const data = Buffer.from(
        JSON.stringify(
          { ...desc, host: 'electron-run-as-node', layout: 'asar-v1', buildNode: desc.node, node: undefined },
          null,
          2,
        ) + '\n',
      );
      append('dsh/' + sub, false, { size: data.length, mode: 0o644 }, hash(data), () => Readable.from([data]));
    } else append('dsh/' + sub, unpacked, fs.statSync(p), f.sha256, () => fs.createReadStream(p));
  }
  expected.sort(byName);
  assert.equal(new Set(expected.map((f) => f.file)).size, expected.length);
  return { original, streams, expected, kept, provenance };
}
async function assemble(cfg, root, dest) {
  const { asar, resedit } = readers(cfg),
    sel = selection(cfg, root);
  assert(!fs.existsSync(dest), 'Preserve an existing ASAR stage');
  fs.mkdirSync(dest, { recursive: true });
  for (const f of sel.kept) {
    const target = path.join(dest, f.file);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(path.join(root, f.file), target, fs.constants.COPYFILE_EXCL);
  }
  const archive = path.join(dest, 'resources/app.asar');
  const output = await asar.createPackageFromStreams(archive, sel.streams);
  if (output && typeof output.on === 'function') await require('node:stream/promises').finished(output);
  const out = I.verifyAsar(archive);
  assert.deepEqual(out.files.sort(byName), sel.expected, 'ASAR members changed');
  const exe = seal(resedit, path.join(root, 'DFCode.exe'), sel.original.headerSha256, out.headerSha256);
  fs.writeFileSync(path.join(dest, 'DFCode.exe'), exe, { flag: 'wx' });
  return {
    layout: 'asar-v1',
    provenance: sel.provenance,
    appSha256: hash(exe),
    archiveSha256: out.sha256,
    headerSha256: out.headerSha256,
    members: out.files.length,
    unpackedDsh: out.files.filter((x) => x.unpacked && x.file.startsWith('dsh/')).length,
    packedDsh: out.files.filter((x) => !x.unpacked && x.file.startsWith('dsh/')).length,
    outputFiles: I.inventoryTree(dest).length,
  };
}
function plan(cfg, input) {
  const { expected, kept, provenance } = selection(cfg, input.payloadRoot);
  const outside = expected.filter((f) => f.unpacked);
  const dsh = expected.filter((f) => f.file.startsWith('dsh/'));
  const unpackedDsh = dsh.filter((f) => f.unpacked).length;
  const { RunAsNode, OnlyLoadAppFromAsar, EnableEmbeddedAsarIntegrityValidation } = input.report.payload.fuses;
  assert(
    [RunAsNode, OnlyLoadAppFromAsar, EnableEmbeddedAsarIntegrityValidation].every((v) => v === 49),
    'Missing Electron ASAR policy',
  );
  return {
    layout: cfg.windowsLayout,
    provenance,
    members: expected.length,
    unpackedDsh,
    packedDsh: dsh.length - unpackedDsh,
    outputFiles: outside.length + kept.length + 2,
    inputSha256: input.input.artifact.sha256,
    runId: input.build.runId,
    workflowCommit: input.build.workflowCommit,
    channel: cfg.channel,
    version: cfg.version,
    reuseSignedInner: cfg.reuseSignedInner === true,
    ...(cfg.windowsPaidInner && { windowsPaidInner: cfg.windowsPaidInner }),
  };
}
function preflight(cfg, input) {
  readers(cfg);
  const expected = plan(cfg, input);
  const file = path.join(cfg.outputDir, 'reports/asar-plan.json');
  I.noLinks(file);
  assert.deepEqual(
    JSON.parse(fs.readFileSync(file, 'utf8')),
    expected,
    'ASAR plan differs from verified CI or signing policy',
  );
  return expected;
}
module.exports = { outside, readers, seal, assemble, selection, byName, verifySource, plan };
// Rebuild from verified inputs to check the archive tree again on resume,
// and bind the unsigned root executable to the resulting integrity resource.
function verifyAssembly(cfg, source, dest, receipt, signed) {
  const { resedit } = readers(cfg);
  const sel = selection(cfg, source);
  const current = I.verifyAsar(path.join(dest, 'resources/app.asar'));
  assert.deepEqual(current.files.sort(byName), sel.expected, 'Unexpected embedded DSH or Studio member');
  assert.equal(current.sha256, receipt.archiveSha256);
  assert.equal(current.headerSha256, receipt.headerSha256);
  assert.deepEqual(sel.provenance, receipt.provenance);
  const expectedExe = seal(
    resedit,
    path.join(source, 'DFCode.exe'),
    sel.original.headerSha256,
    current.headerSha256,
  );
  assert.equal(hash(expectedExe), receipt.appSha256);
  const files = I.inventoryTree(dest);
  assert.equal(files.length, receipt.outputFiles);
  const other = files.filter(
    (f) =>
      f.file !== 'DFCode.exe' &&
      f.file !== 'resources/app.asar' &&
      !f.file.startsWith('resources/app.asar.unpacked/'),
  );
  assert.deepEqual(other, sel.kept, 'Unexpected application file change');
  if (!signed) assert.equal(hashFile(path.join(dest, 'DFCode.exe')), receipt.appSha256);
  assert.equal(current.packageJson.studioRevision, cfg.studioCommit);
  assert.equal(current.packageJson.studioDshLayout, 'asar-v1');
  return files;
}
module.exports.preflight = preflight;

module.exports.verifyAssembly = verifyAssembly;

// A cache entry is named after the exact unsigned input. Never authorize a
// different program just because its publisher or filename matches. The native
// signing driver still verifies publisher, timestamp, trust and journal.
function importSignedInner(config, root) {
  const S = require('./windows-sign.cjs');
  const reused = Object.create(null);
  const copies = [];
  const pending = new Map((config.windowsPaidInner || []).map((e) => [e.file, e.sha256]));
  for (const entry of I.inventoryTree(root)) {
    if (['DFCode.exe', 'resources/dsh/node.exe'].includes(entry.file)) continue;
    const file = path.join(root, entry.file);
    const pe = I.inspectPe(file);
    if (!pe || pe.signed) continue;
    if (pending.has(entry.file)) {
      assert.equal(entry.sha256, pending.get(entry.file), 'Paid target differs from the approved CI input');
      pending.delete(entry.file);
      continue;
    }
    const cached = path.join(config.outputDir, 'signed-inner', entry.sha256 + path.extname(file));
    I.noLinks(cached);
    assert(
      fs.existsSync(cached) && fs.statSync(cached).isFile(),
      'Missing signed inner cache entry: ' + entry.file,
    );
    const expected = S.originalContent(file);
    S.verifyOriginalContent(cached, expected);
    copies.push({ file, cached, expected });
    reused[entry.file] = hashFile(cached);
  }
  assert.equal(pending.size, 0, 'Paid target missing or already signed');
  for (const { file, cached, expected } of copies) {
    fs.copyFileSync(cached, file);
    S.verifyOriginalContent(file, expected);
  }
  return reused;
}
module.exports.importSignedInner = importSignedInner;

// Compute a transferable receipt from verified CI bytes. No local patch or
// uncommitted Studio source may substitute for the executable's actual input.
async function preparePlans(config) {
  const W = require('./windows-input.cjs'),
    P = require('./windows-package.cjs');
  const parent = path.join(config.outputDir, '.work.noindex');
  I.noLinks(parent);
  fs.mkdirSync(parent, { recursive: true });
  const work = fs.mkdtempSync(path.join(parent, 'asar-plan-'));
  const input = await W.verifyAndExtractInput(config, { destination: path.join(work, 'ci') });
  const tools = P.validateToolchain(config, input);
  require('./windows-nsis-layout.cjs').review(P.dependencies(config).builderCli);
  const compact = require('./windows-compact.cjs').prepareCompact(config, input, work);
  const result = plan(config, compact.input);
  for (const [key, receipt] of [
    ['compact', compact.receipt],
    ['asar', result],
  ]) {
    const file = path.join(config.outputDir, 'reports', key + '-plan.json');
    I.noLinks(file);
    if (fs.existsSync(file)) assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), receipt);
    else fs.writeFileSync(file, JSON.stringify(receipt, null, 2) + '\n', { flag: 'wx' });
  }
  return { work, tools, result, input: compact.input };
}
module.exports.preparePlans = preparePlans;
if (require.main === module) {
  const config = require('./config.cjs').loadConfig(process.argv[2]);
  assert.equal(config.windowsLayout, 'asar-v1');
  preparePlans(config)
    .then(({ result }) => console.log(JSON.stringify(result, null, 2)))
    .catch((e) => {
      console.error(e.message);
      process.exitCode = 1;
    });
}

// Check the entire inventory before any paid request, including on resume.
// Only the original CI file and digest pair can authorize an inner request.
function innerSigningPolicy(config, input, payload, files, signer) {
  const paid = new Set();
  if (!config.reuseSignedInner) return paid;
  for (const item of config.windowsPaidInner || []) {
    const original = input.report.payload.peFiles.find((e) => e.file === item.file);
    assert(
      original && !original.signed && original.sha256 === item.sha256 && files.some((e) => e.file === item.file),
      'Unapproved inner signing input',
    );
    paid.add(item.file);
  }
  for (const entry of files) {
    const file = path.join(payload, entry.file);
    if (paid.has(entry.file)) {
      const expected = config.windowsPaidInner.find((f) => f.file === entry.file);
      if (hashFile(file) === expected.sha256) continue;
    }
    const identity = signer.verifySignature(file, config);
    assert(identity.valid, 'Invalid cached or vendor signature: ' + entry.file);
    if (paid.has(entry.file)) assert.equal(identity.identity, 'configured');
  }
  return paid;
}
module.exports.innerSigningPolicy = innerSigningPolicy;
