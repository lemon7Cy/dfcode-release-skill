// Copied into the pinned workflow checkout so CI and local collection use the same contract.
"use strict"
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const { createHash } = require("node:crypto")
const { createRequire } = require("node:module")
const { execFileSync } = require("node:child_process")

const json = file => JSON.parse(fs.readFileSync(file, "utf8").replace(/^\uFEFF/, ""))
const sha = data => createHash("sha256").update(data).digest("hex")
const commit = value => typeof value === "string" && /^[a-f0-9]{40}$/.test(value)

function source(workspace, platform) {
  assert(["darwin", "win32"].includes(platform), "Invalid CU platform")
  const lockFile = path.join(workspace, "scripts/computer-use-lock.json")
  const verifier = path.join(workspace, "scripts/sync-computer-use.mjs")
  assert.equal(fs.existsSync(lockFile), fs.existsSync(verifier), "Incomplete Studio CU source lock")
  let result
  if (fs.existsSync(lockFile)) {
    const lock = json(lockFile)
    const pins = JSON.parse(execFileSync(process.execPath, [verifier, "verify", platform], { cwd: workspace, encoding: "utf8" }))
    assert(commit(pins.shared) && (commit(pins.platform) || (platform === "win32" && pins.platform === null)), "Invalid CU verifier output")
    assert.equal(pins.shared, lock.shared.commit)
    assert.equal(pins.platform, lock[platform] === null ? null : lock[platform].commit)
    result = { repository: lock.repository, shared: pins.shared, platform: pins.platform }
  }
  if (platform === "win32") {
    const runtimeFile = path.join(workspace, "scripts/computer-use-win-runtime-lock.json")
    if (result || fs.existsSync(runtimeFile)) {
      const runtime = json(runtimeFile)
      assert([1, 2].includes(runtime.version) && runtime.platform === "win32" && runtime.arch === "x64", "Unsupported Windows CU artifact lock")
      const legacy = runtime.version === 1
      const sourceCommit = legacy ? null : runtime.source.commit
      assert(sourceCommit === null || commit(sourceCommit), "Invalid Windows CU source commit")
      const exe = runtime.files.find(file => file.path === "dfcode-computer-use.exe")
      assert(exe && [exe.sha256, runtime.assetSha256].every(value => /^[a-f0-9]{64}$/.test(value)), "Invalid Windows CU artifact lock")
      if (result?.platform) assert.equal(sourceCommit, result.platform, "Windows CU asset needs rebuilding for the selected source pin")
      if (legacy) assert(/^[a-f0-9]{64}$/.test(runtime.files.find(f => f.path === "dfcode-preview-host.node")?.sha256), "Invalid legacy preview lock")
      result = { ...result, artifact: { repository: runtime.repository, release: runtime.release, asset: runtime.asset,
        assetSha256: runtime.assetSha256, exeSha256: exe.sha256, sourceCommit, ...(legacy && { legacyPreviewSha256: runtime.files.find(f => f.path === "dfcode-preview-host.node")?.sha256 }) } }
    }
  }
  return result ?? null
}

function verifyPackage(workspace, platform, resources, cu, pkg) {
  if (!cu) return
  if (cu.shared) {
    if (!pkg) {
      const desktop = createRequire(path.join(workspace, "packages/desktop/package.json"))
      const builder = createRequire(desktop.resolve("electron-builder/package.json"))
      const lib = createRequire(builder.resolve("app-builder-lib/package.json"))
      pkg = JSON.parse(lib("@electron/asar").extractFile(path.join(resources, "app.asar"), "package.json"))
    }
    assert.equal(pkg.computerUseSharedRevision, cu.shared, "Packaged shared CU revision mismatch")
    assert.equal(pkg.computerUseRevision, cu.platform ?? undefined, "Packaged platform CU revision mismatch")
  }
  const native = path.join(resources, "computer-use/native")
  if (platform === "win32") {
    assert.equal(sha(fs.readFileSync(path.join(native, "dfcode-computer-use.exe"))), cu.artifact.exeSha256, "Unsigned CU helper hash mismatch")
    const manifest = json(path.join(native, "manifest.json"))
    if (cu.artifact.legacyPreviewSha256) {
      assert.equal(sha(fs.readFileSync(path.join(native, "dfcode-preview-host.node"))), cu.artifact.legacyPreviewSha256, "Legacy CU preview hash mismatch")
      return
    }
    assert.equal(manifest.source?.commit, cu.artifact.sourceCommit, "CU helper source mismatch")
    assert.equal(manifest.release?.sha256, cu.artifact.assetSha256, "CU helper archive mismatch")
  } else {
    const sdk = path.join(resources, "computer-use/cua-sdk")
    const pinned = json(path.join(workspace, "packages/desktop/computer-use/cua-sdk/manifest.json"))
    assert.deepEqual(json(path.join(sdk, "manifest.json")), pinned, "Packaged Mac CU SDK manifest mismatch")
    for (const file of [path.join(native, "dfcode-computer-use"), path.join(native, "dfcode-preview-host.node"), ...pinned.binaries.map(name => path.join(sdk, name))])
      assert(fs.statSync(file).isFile() && fs.statSync(file).size > 0, "Missing Mac CU native resource: " + file)
  }
}

if (require.main === module) {
  const [platform, resources, receipt] = process.argv.slice(2)
  const cu = source(process.cwd(), platform)
  verifyPackage(process.cwd(), platform, resources, cu)
  fs.writeFileSync(receipt, JSON.stringify(cu) + "\n", { flag: "wx" })
}
module.exports = { source, verifyPackage }
