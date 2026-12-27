'use strict';
// Derive an offline Windows signing baseline only after checking the full CI input.
// Never mutate the extracted tree, app.asar, source proof, or any native component.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

const { inventoryTree, inspectPe, safeName } = require('./windows-payload.cjs');
const { hashFile } = require('./io.cjs');
const prefix = 'resources/dsh/node_modules/@deepseek-ai/dsh/';
const digest = (data) => createHash('sha256').update(JSON.stringify(data)).digest('hex');

function omission(file) {
  if (!file.startsWith(prefix)) return;
  const rel = file.slice(prefix.length);
  if (/(^|\/)(?:licen[cs]e|notice|copyright|copying|third[-_]?party|patents|legal)/i.test(rel)) return;
  // All five source trees used by verifyResources must survive byte for byte.
  if (/^node_modules\/@deepseek-ai\/dsh-(cua|cua-windows|cua-mcp|cua-animations|app-cast)\/src\//.test(rel))
    return;
  if (/\.(?:[cm]?[jt]s|css)\.map$/.test(rel)) return 'debugMap';
  if (/\.d\.[cm]?ts$/.test(rel) || /\.tsbuildinfo$/.test(rel)) return 'typings';
  if (/^node_modules\/node-pty\/prebuilds\/win32-x64\/[^/]+\.pdb$/.test(rel)) return 'symbols';
  if (rel === 'node_modules/@koromix/koffi-win32-x64/win32_x64/koffi.lib') return 'importLibrary';
  // Only the CLI's own manual, never plugin skills, prompts or package notices.
  if (/^docs\/.+\.(md|png|svg)$/.test(rel)) return 'cliManual';
  if (/^node_modules\/(?:zod\/src|ajv\/lib)\/.+\.ts$/.test(rel)) return 'librarySource';
}

function plan(files) {
  const kept = [],
    removed = [],
    groups = {};
  for (const entry of files) {
    const reason = omission(safeName(entry.file));
    if (!reason) {
      kept.push(entry);
      continue;
    }
    removed.push(entry);
    const g = (groups[reason] ??= { count: 0, bytes: 0 });
    g.count++;
    g.bytes += entry.size;
  }
  const receipt = {
    schemaVersion: 1,
    layout: 'compact-v1',
    inputFiles: files.length,
    outputFiles: kept.length,
    droppedFiles: removed.length,
    droppedBytes: removed.reduce((n, f) => n + f.size, 0),
    inputHash: digest(files),
    outputHash: digest(kept),
    removedHash: digest(removed),
    groups,
  };
  return { kept, removed, receipt };
}

function prepareCompact(config, input, work, previous) {
  assert(
    config.windowsLayout === 'asar-v1' && ['latest', 'beta'].includes(config.channel),
    'Unexpected Windows layout',
  );
  const dsh = input.report.buildInfo.computerUse?.dsh;
  assert(
    input.report.passed &&
      dsh?.version === '0.3.0-rc.4' &&
      dsh.commit === '22a53e17f6b4c38096bfa655da76c46f2f9887b3' &&
      dsh.target === 'win32-x64',
    'Unreviewed compact DSH runtime',
  );
  const files = inventoryTree(input.payloadRoot);
  assert.deepEqual(files, input.report.payload.files, 'Compact source differs from verified input');
  const { kept, removed, receipt } = plan(files);
  assert(
    receipt.droppedFiles > 0 && kept.some((x) => x.file === prefix + 'lib/bin.js'),
    'Missing DSH runtime or no compact assets',
  );
  for (const { file } of removed)
    assert(!inspectPe(path.join(input.payloadRoot, file)), 'Refusing to omit a PE: ' + file);
  const payloadRoot = path.join(work, 'compact-base');
  if (!previous) {
    assert(!fs.existsSync(payloadRoot), 'Preserve incomplete compact staging');
    fs.mkdirSync(payloadRoot, { recursive: true });
    for (const { file } of kept) {
      const dest = path.join(payloadRoot, file);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.copyFileSync(path.join(input.payloadRoot, file), dest, fs.constants.COPYFILE_EXCL);
    }
  } else assert.deepEqual(previous, receipt, 'Compact policy or original input changed');
  assert.deepEqual(inventoryTree(payloadRoot), kept, 'Unexpected compact file set or bytes');
  return { input: { ...input, payloadRoot }, receipt };
}
module.exports = { omission, plan, prepareCompact };
