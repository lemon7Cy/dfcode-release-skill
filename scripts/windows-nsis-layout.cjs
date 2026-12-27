'use strict';
// Loaded only by the dedicated electron-builder child, never by the app.
// Work on a private copy. Keep electron-builder's signed uninstaller path.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { createRequire } = require('node:module');
const { createHash } = require('node:crypto');

function review(cli) {
  const builder = createRequire(fs.realpathSync(cli));
  assert.equal(builder('app-builder-lib/package.json').version, '26.15.3', 'Review new NSIS templates before use');
  const root = path.join(path.dirname(builder.resolve('app-builder-lib/package.json')), 'templates/nsis');
  const rel = 'include/extractAppPackage.nsh';
  const base = fs.readFileSync(path.join(root, rel), 'utf8').replaceAll('\r\n', '\n');
  assert.equal(
    createHash('sha256').update(base).digest('hex'),
    'e4174388a0f7a1df0b85a0742aa1ea7a4b2b18f9f29dccd6ef10a66212f68148',
    'Unexpected NSIS extractor',
  );
  const anchor = '  # Retry counter';
  assert.equal(base.split(anchor).length, 2);
  const move = fs.readFileSync(path.join(__dirname, 'windows-resource-move.nsh'), 'utf8');
  return { builder, root, rel, patched: base.replace(anchor, () => move + '\n' + anchor) };
}
function activate(cli, dir) {
  const { builder, root, rel, patched } = review(cli);
  builder('app-builder-lib');
  const util = builder('app-builder-lib/out/targets/nsis/nsisUtil.js');
  assert.equal(fs.realpathSync(util.nsisTemplatesDir), fs.realpathSync(root));
  assert(!fs.existsSync(dir), 'Preserve previous NSIS stage');
  fs.cpSync(root, dir, { recursive: true, force: false, errorOnExist: true });
  fs.writeFileSync(path.join(dir, rel), patched);
  util.nsisTemplatesDir = dir;
  assert.equal(util.nsisTemplatesDir, dir);
}
if (require.main === module) {
  const cli = path.resolve(process.argv[2]);
  activate(cli, path.join(process.cwd(), 'compact-nsis'));
  process.argv.splice(1, 1);
  require(cli);
}
module.exports = { review, activate };

// Verify the compiled installer itself, not just an intermediate template.
function verifyInstaller(installer) {
  const data = fs.readFileSync(installer);
  const u32 = (n) => data.readUInt32LE(n);
  const pe = u32(60);
  assert(data.subarray(0, 2).toString() === 'MZ' && u32(pe) === 0x4550);
  const count = data.readUInt16LE(pe + 6);
  assert(count > 0 && count <= 96);
  let overlay = 0;
  for (let j = 0; j < count; j++) {
    const pos = pe + 24 + data.readUInt16LE(pe + 20) + j * 40;
    overlay = Math.max(overlay, u32(pos + 16) + u32(pos + 20));
  }
  assert(data.subarray(overlay + 4, overlay + 20).equals(Buffer.from('efbeadde4e756c6c736f6674496e7374', 'hex')));
  const value = u32(overlay + 28),
    bytes = value & 0x7fffffff;
  assert(bytes > 0 && bytes <= 16 * 1024 ** 2 && overlay + 32 + bytes <= data.length);
  const raw = data.subarray(overlay + 32, overlay + 32 + bytes);
  const hdr = value >>> 31 ? require('node:zlib').inflateRawSync(raw, { maxOutputLength: 16 * 1024 ** 2 }) : raw;
  assert.equal(hdr.length, u32(overlay + 20));
  for (const marker of [
    'DFCode compact resources promoted',
    'DFCode compact resources copy fallback',
    'MoveFileExW',
    '7z-out',
    '--updated',
  ]) {
    assert(hdr.includes(Buffer.from(marker, 'utf16le')), 'Missing Windows install path: ' + marker);
  }
}
module.exports.verifyInstaller = verifyInstaller;
