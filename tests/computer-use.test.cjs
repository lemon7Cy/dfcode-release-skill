"use strict"
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const os = require("node:os")
const { createHash } = require("node:crypto")
const { source, verifyPackage } = require("../scripts/computer-use.cjs")
const { createBuilderConfig } = require("../scripts/windows-package.cjs")

const hash = bytes => createHash("sha256").update(bytes).digest("hex")
const shared = "1".repeat(40), mac = "2".repeat(40), win = "3".repeat(40)
function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "cu-release-"))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const write = (name, data) => {
    const file = path.join(root, name)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, typeof data === "string" ? data : JSON.stringify(data))
  }
  const pins = win32 => {
    write("scripts/computer-use-lock.json", { repository: "example/cu", shared: { commit: shared }, darwin: { commit: mac }, win32 })
    write("scripts/sync-computer-use.mjs", 'import fs from "node:fs"; const s=JSON.parse(fs.readFileSync("scripts/computer-use-lock.json"));console.log(JSON.stringify({shared:s.shared.commit,platform:s[process.argv[3]]?.commit ?? null}))')
  }
  const asset = (commit, version = 2) => {
    const lock = { version, platform: "win32", arch: "x64", source: { commit }, repository: "example/assets", release: "r1", asset: "helper.zip",
      assetSha256: hash("archive"), files: [{ path: "dfcode-computer-use.exe", sha256: hash("exe") }] }
    if (version === 1) { delete lock.source; lock.files.push({ path: "dfcode-preview-host.node", sha256: hash("module") }) }
    write("scripts/computer-use-win-runtime-lock.json", lock)
    write("resources/computer-use/native/manifest.json", version === 1 ? { sourceRevision: "legacy" } : { source: { commit }, release: { sha256: lock.assetSha256 } })
    write("resources/computer-use/native/dfcode-computer-use.exe", "exe")
    write("resources/computer-use/native/dfcode-preview-host.node", "module")
  }
  return { root, resources: path.join(root, "resources"), write, pins, asset }
}

test("pre-CU checkout requires no resources; legacy Windows assets retain their actual provenance", t => {
  const f = fixture(t)
  for (const platform of ["darwin", "win32"]) {
    assert.equal(source(f.root, platform), null)
    verifyPackage(f.root, platform, f.resources, null)
  }
  for (const version of [1, 2]) {
    f.asset(null, version)
    const cu = source(f.root, "win32")
    assert.equal(cu.shared, undefined)
    assert.equal(cu.artifact.sourceCommit, null)
    verifyPackage(f.root, "win32", f.resources, cu)
  }
})

test("Windows handles the transition and refuses mismatched source, package or helper bytes", t => {
  const f = fixture(t)
  f.pins(null); f.asset(null)
  const pending = source(f.root, "win32")
  verifyPackage(f.root, "win32", f.resources, pending, { computerUseSharedRevision: shared })
  assert.throws(() => verifyPackage(f.root, "win32", f.resources, pending, { computerUseSharedRevision: shared, computerUseRevision: mac }), /platform/)
  f.pins({ commit: win })
  assert.throws(() => source(f.root, "win32"), /rebuilding/)
  f.asset(win)
  const cu = source(f.root, "win32"), pkg = { computerUseSharedRevision: shared, computerUseRevision: win }
  verifyPackage(f.root, "win32", f.resources, cu, pkg)
  f.write("resources/computer-use/native/dfcode-computer-use.exe", "different")
  assert.throws(() => verifyPackage(f.root, "win32", f.resources, cu, pkg), /hash mismatch/)
})

test("Mac checks its own pin, the shared pin, the SDK manifest and the packaged native resources", t => {
  const f = fixture(t); f.pins({ commit: win })
  const pins = source(f.root, "darwin"), pkg = { computerUseSharedRevision: shared, computerUseRevision: mac }
  assert.equal(pins.platform, mac)
  const manifest = { binaries: ["lib.dylib"] }
  f.write("packages/desktop/computer-use/cua-sdk/manifest.json", manifest)
  f.write("resources/computer-use/cua-sdk/manifest.json", manifest)
  for (const name of ["cua-sdk/lib.dylib", "native/dfcode-computer-use", "native/dfcode-preview-host.node"]) f.write("resources/computer-use/" + name, "binary")
  verifyPackage(f.root, "darwin", f.resources, pins, pkg)
  assert.throws(() => verifyPackage(f.root, "darwin", f.resources, pins, { ...pkg, computerUseSharedRevision: win }), /shared/)
  fs.unlinkSync(path.join(f.resources, "computer-use/native/dfcode-preview-host.node"))
  assert.throws(() => verifyPackage(f.root, "darwin", f.resources, pins, pkg), /dfcode-preview-host/)
  fs.unlinkSync(path.join(f.root, "scripts/computer-use-lock.json"))
  assert.throws(() => source(f.root, "darwin"), /Incomplete/)
})

test("Windows signs a prepackaged CU payload while retaining the DFCode deep link registration", t => {
  const f = fixture(t); f.write("resources/dfcode-icon.ico", "icon")
  const build = { appId: "ai.dfcode.studio", productName: "DFCode", artifactName: "DFCode-${version}-${arch}.${ext}",
    protocols: [{ name: "DFCode", schemes: ["dfcode"] }], beforePack: "./scripts/build-macos-window-controls.mjs", nsis: {},
    win: { requestedExecutionLevel: "asInvoker", signExecutable: true, extraResources: [{ from: "${env.STUDIO_COMPUTER_WIN_X64_RUNTIME}", to: "computer-use/native", filter: ["dfcode-computer-use.exe", "manifest.json"] }] } }
  const make = () => createBuilderConfig({ windows: { publisherName: "test" } }, { build }, f.root, f.root, "37")
  assert.deepEqual(make().protocols, build.protocols); assert.equal(make().beforePack, undefined); assert.equal(make().win.extraResources, undefined)
  build.win.extraResources[0].from = "other"
  assert.throws(make, /Unreviewed Windows extraResources/)
})
