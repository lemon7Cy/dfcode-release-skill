"use strict"
const { test } = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const os = require("node:os")
const { createHash } = require("node:crypto")
const { runtimeDependency, source, summary, verifyPackage } = require("../scripts/computer-use.cjs")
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

// A thin 64-bit Mach-O: header, one LC_CODE_SIGNATURE (data at the end), the
// code, then a signature blob. signature changes only what signing changes.
function machO(code, signature = "sig-A") {
  const header = Buffer.alloc(32), command = Buffer.alloc(16), body = Buffer.from(code, "latin1"), blob = Buffer.from(signature, "latin1")
  header.writeUInt32LE(0xfeedfacf, 0); header.writeUInt32LE(0x0100000c, 4); header.writeUInt32LE(1, 16); header.writeUInt32LE(16, 20)
  command.writeUInt32LE(0x1d, 0); command.writeUInt32LE(16, 4); command.writeUInt32LE(48 + body.length, 8); command.writeUInt32LE(blob.length, 12)
  return Buffer.concat([header, command, body, blob]).toString("latin1")
}

// Studio 12-10 on: the runtime arrives as @lemon7cy/computer-use-runtime.
function runtimeFixture(t, { version = "0.3.2", manifestVersion = version } = {}) {
  const f = fixture(t)
  f.write("packages/desktop/package.json", { name: "@studio/desktop", dependencies: { "@lemon7cy/computer-use-runtime": version } })
  f.write("bun.lock", `"@lemon7cy/computer-use-runtime": ["@lemon7cy/computer-use-runtime@${version}", ""]`)
  const pkg = "packages/desktop/node_modules/@lemon7cy/computer-use-runtime/"
  const files = { "darwin-arm64/native/dfcode-computer-use": machO("helper code"), "darwin-arm64/cua-sdk/manifest.json": "{}", "darwin-arm64/cua-sdk/node_modules/x/lib.dylib": machO("library code"), "win32-x64/native/dfcode-computer-use.exe": "MZ exe", "broker.mjs": "export {}" }
  for (const [name, data] of Object.entries(files)) fs.mkdirSync(path.dirname(path.join(f.root, pkg, name)), { recursive: true }), fs.writeFileSync(path.join(f.root, pkg, name), Buffer.from(data, "latin1"))
  f.write(pkg + "package.json", { name: "@lemon7cy/computer-use-runtime", version })
  f.write(pkg + "manifest.json", { version: manifestVersion, source: { repository: "example/cu", commit: mac },
    platforms: { "darwin-arm64": { team: "TEAM" }, "win32-x64": { signed: false, builtFrom: win } },
    files: Object.entries(files).map(([p, data]) => ({ path: p, bytes: Buffer.byteLength(data, "latin1"), sha256: hash(Buffer.from(data, "latin1")) })) })
  const app = { computerUseRuntimeVersion: version, computerUseRevision: mac, dependencies: { "@lemon7cy/computer-use-runtime": version } }
  const copy = (platform, resources) => {
    const dir = platform === "darwin" ? "darwin-arm64/" : "win32-x64/"
    for (const name of Object.keys(files).filter(n => n.startsWith(dir) && (platform === "darwin" || n.endsWith(".exe")))) {
      const target = path.join(resources, "computer-use", name.slice(dir.length))
      fs.mkdirSync(path.dirname(target), { recursive: true }); fs.copyFileSync(path.join(f.root, pkg, name), target)
    }
  }
  return { ...f, app, copy, pkgRoot: path.join(f.root, pkg) }
}

test("runtime package: provenance comes from the pinned package manifest, before and after install", t => {
  const f = runtimeFixture(t)
  assert.equal(runtimeDependency(f.root), "0.3.2")
  const macCu = source(f.root, "darwin"), winCu = source(f.root, "win32")
  assert.equal(macCu.commit, mac); assert.equal(macCu.team, "TEAM")
  assert.deepEqual(Object.keys(macCu.files).sort(), ["cua-sdk/manifest.json", "cua-sdk/node_modules/x/lib.dylib", "native/dfcode-computer-use"])
  assert.equal(winCu.builtFrom, win); assert.deepEqual(Object.keys(winCu.files), ["native/dfcode-computer-use.exe"])
  const brief = summary(macCu)
  assert.equal(brief.fileCount, 3); assert.match(brief.filesSha256, /^[a-f0-9]{64}$/); assert.equal(brief.files, undefined)
  // A range, a version bun.lock does not hold, or a manifest of another version are refused.
  f.write("packages/desktop/package.json", { dependencies: { "@lemon7cy/computer-use-runtime": "^0.3.2" } })
  assert.throws(() => source(f.root, "darwin"), /exact version/)
  f.write("packages/desktop/package.json", { dependencies: { "@lemon7cy/computer-use-runtime": "0.3.3" } })
  assert.throws(() => source(f.root, "darwin"), /bun\.lock/)
  const g = runtimeFixture(t, { manifestVersion: "0.3.1" })
  assert.throws(() => source(g.root, "darwin"), /manifest version/)
  // The package and the earlier source lock never mix.
  f.write("packages/desktop/package.json", { dependencies: { "@lemon7cy/computer-use-runtime": "0.3.2" } })
  f.write("scripts/computer-use-win-runtime-lock.json", {})
  assert.throws(() => source(f.root, "win32"), /mixes/)
})

test("runtime package: the packaged app must carry exactly the manifest's files", t => {
  const f = runtimeFixture(t), cu = source(f.root, "darwin")
  f.copy("darwin", f.resources)
  assert.deepEqual(verifyPackage(f.root, "darwin", f.resources, cu, f.app).binaries, ["cua-sdk/node_modules/x/lib.dylib", "native/dfcode-computer-use"])
  // electron-builder skips a top-level node_modules under a copy source: the 12-12 failure.
  fs.rmSync(path.join(f.resources, "computer-use/cua-sdk/node_modules"), { recursive: true })
  assert.throws(() => verifyPackage(f.root, "darwin", f.resources, cu, f.app), /lacks a Computer Use runtime file: cua-sdk\/node_modules/)
  f.copy("darwin", f.resources)
  fs.writeFileSync(path.join(f.resources, "computer-use/cua-sdk/manifest.json"), "changed")
  assert.throws(() => verifyPackage(f.root, "darwin", f.resources, cu, f.app), /differs from its manifest/)
  // A Mach-O re-signed (only its signature differs) is the same binary; changed code is not.
  f.copy("darwin", f.resources)
  fs.writeFileSync(path.join(f.resources, "computer-use/native/dfcode-computer-use"), Buffer.from(machO("helper code", "sig-B, longer"), "latin1"))
  verifyPackage(f.root, "darwin", f.resources, cu, f.app)
  fs.writeFileSync(path.join(f.resources, "computer-use/native/dfcode-computer-use"), Buffer.from(machO("helper c0de"), "latin1"))
  assert.throws(() => verifyPackage(f.root, "darwin", f.resources, cu, f.app), /beyond its signature/)
  // Whether a file is a binary comes from the installed package: a data file
  // replaced by a Mach-O is a changed file, not a signed one.
  f.copy("darwin", f.resources)
  fs.writeFileSync(path.join(f.resources, "computer-use/cua-sdk/manifest.json"), Buffer.from(machO("{}"), "latin1"))
  assert.throws(() => verifyPackage(f.root, "darwin", f.resources, cu, f.app), /differs from its manifest/)
  f.copy("darwin", f.resources)
  fs.writeFileSync(path.join(f.resources, "computer-use/extra.txt"), "x")
  assert.throws(() => verifyPackage(f.root, "darwin", f.resources, cu, f.app), /differ from the runtime manifest/)
  fs.unlinkSync(path.join(f.resources, "computer-use/extra.txt"))
  assert.throws(() => verifyPackage(f.root, "darwin", f.resources, cu, { ...f.app, computerUseRevision: win }), /revision/)
  assert.throws(() => verifyPackage(f.root, "darwin", f.resources, cu, { ...f.app, computerUseRuntimeVersion: "0.3.1" }), /version/)
})

test("runtime package: the unsigned Windows input carries the package's exact helper", t => {
  const f = runtimeFixture(t), cu = source(f.root, "win32")
  f.copy("win32", f.resources)
  assert.deepEqual(verifyPackage(f.root, "win32", f.resources, cu, f.app).binaries, ["native/dfcode-computer-use.exe"])
  fs.writeFileSync(path.join(f.resources, "computer-use/native/dfcode-computer-use.exe"), "MZ other")
  assert.throws(() => verifyPackage(f.root, "win32", f.resources, cu, f.app), /differs from its manifest/)
})

test("Windows repackaging accepts the runtime-package helper rule and declared fuses only", t => {
  const f = fixture(t); f.write("resources/dfcode-icon.ico", "icon")
  const build = { appId: "ai.dfcode.studio", productName: "DFCode", artifactName: "DFCode-${version}-${arch}.${ext}", nsis: {},
    electronFuses: { runAsNode: true, onlyLoadAppFromAsar: true },
    win: { requestedExecutionLevel: "asInvoker", signExecutable: true, extraResources: [{ from: "node_modules/@lemon7cy/computer-use-runtime/win32-x64/native", to: "computer-use/native", filter: ["dfcode-computer-use.exe"] }] } }
  const make = () => createBuilderConfig({ windows: { publisherName: "test" } }, { build }, f.root, f.root, "37")
  assert.equal(make().win.extraResources, undefined); assert.equal(make().electronFuses, undefined)
  build.electronFuses.madeUp = true
  assert.throws(make, /unsupported Electron fuse/)
  delete build.electronFuses.madeUp
  build.win.extraResources[0].filter = ["*"]
  assert.throws(make, /Unreviewed Windows extraResources/)
})
