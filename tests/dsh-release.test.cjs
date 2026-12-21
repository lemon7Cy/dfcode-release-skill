"use strict"
const test = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const os = require("node:os")
const { createHash } = require("node:crypto")
const CU = require("../scripts/computer-use.cjs")
const Fuses = require("../scripts/fuses.cjs")
const PE = require("../scripts/windows-payload.cjs")
const { createBuilderConfig } = require("../scripts/windows-package.cjs")
const { renderWorkflow } = require("../scripts/render-workflow.cjs")
const sha = (data) => createHash("sha256").update(data).digest("hex")
function temp(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "dsh-release-test-"))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  return root
}
const pkg = "@lemon7cy/computer-use-runtime"
test("accept exact prereleases only when the frozen lock agrees", (t) => {
  const root = temp(t)
  fs.mkdirSync(path.join(root, "packages/desktop"), { recursive: true })
  for (const v of [
    "0.3.5-integration.3",
    "0.3.5",
    "^0.3.5",
    "0.3.x",
    "0.3.5-01",
    "1.0.0; cmd",
    "latest",
    "0.3.5-rc..3",
    "0.3.5-rc.3\n",
  ]) {
    fs.writeFileSync(path.join(root, "packages/desktop/package.json"), JSON.stringify({ dependencies: { [pkg]: v } }))
    fs.writeFileSync(path.join(root, "bun.lock"), JSON.stringify(pkg + "@" + v))
    if (v === "0.3.5" || v === "0.3.5-integration.3") {
      assert.equal(CU.runtimeDependency(root), v)
      fs.writeFileSync(path.join(root, "bun.lock"), "")
      assert.throws(() => CU.runtimeDependency(root), /bun.lock/)
    } else assert.throws(() => CU.runtimeDependency(root), /exact version/)
  }
})
test("accept the two known v1 fuse layouts and preserve the Electron 44 tail byte", (t) => {
  const file = path.join(temp(t), "fuses")
  function read(values) {
    fs.writeFileSync(
      file,
      Buffer.concat([
        Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"),
        Buffer.from([1, values.length]),
        Buffer.from(values),
      ]),
    )
    const fd = fs.openSync(file, "r")
    try {
      return Fuses.readFuseWire(fd, fs.statSync(file).size)
    } finally {
      fs.closeSync(fd)
    }
  }
  assert.equal(read("10001101").values.length, 8)
  assert.equal(read("100011011").byName.WasmTrapHandlers, 49)
  assert.throws(() => read("10001101x"), /fuse value/)
  assert.throws(() => read("1000110110"), /fuse count/)
})
test("repackage only the reviewed Windows DSH resources and unpacked relay", (t) => {
  const root = temp(t)
  fs.mkdirSync(path.join(root, "resources"))
  fs.writeFileSync(path.join(root, "resources/dfcode-icon.ico"), "icon")
  const build = {
    appId: "ai.dfcode.studio",
    productName: "DFCode",
    artifactName: "DFCode-${version}-${arch}.${ext}",
    asarUnpack: ["dsh-plugin.mjs", "chrome-native-host.mjs"],
    nsis: {},
    win: {
      requestedExecutionLevel: "asInvoker",
      signExecutable: true,
      extraResources: [{ from: "resources", to: ".", filter: ["dsh/**/*"] }],
    },
  }
  const make = () => createBuilderConfig({ windows: { publisherName: "test" } }, { build }, root, root, "44.11.5")
  assert.equal(make().win.extraResources, undefined)
  build.asarUnpack.push("**/*")
  assert.throws(make, /asarUnpack/)
  build.asarUnpack.pop()
  build.win.extraResources[0].from = "elsewhere"
  assert.throws(make, /extraResources/)
})

const Dsh = require("../scripts/dsh.cjs")
const { pinnedDshVendor } = require("../scripts/windows-sign.cjs")
const pin = {
  version: "0.3.0-rc.4",
  commit: "22a53e17f6b4c38096bfa655da76c46f2f9887b3",
  windowsCu: "7eab3cd592392f2df9e1c94f6944b6d0b1235f9b",
  electron: "44.11.5",
  nodeVersion: "24.24.0",
  identity: {
    name: "DFCode Computer Use",
    bundleId: "ai.dfcode.studio.computer-use",
    executable: "dfcode-computer-use",
    companion: "dfcode-app-cast-helper",
    companionId: "ai.dfcode.studio.computer-use.capture",
    icon: "dfcode-icon.icns",
    support: "DFCode/Computer Use",
  },
  iconSha256: sha("icon"),
}
const base = "node_modules/@deepseek-ai/dsh"
const modules = base + "/node_modules/@deepseek-ai"
const winNative = modules + "/dsh-cua-windows/native/bin/win-x64"
function write(root, name, contents) {
  const file = path.join(root, name)
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(
    file,
    typeof contents === "string" || Buffer.isBuffer(contents) ? contents : JSON.stringify(contents),
  )
}

test("source pins drive Windows checkout, both runtime steps and the beta workflow", (t) => {
  const root = temp(t),
    desktop = "packages/desktop/"
  const dsh = { extraResources: [{ from: "resources", to: ".", filter: ["dsh/**/*"] }] }
  write(root, desktop + "package.json", { devDependencies: { electron: pin.electron }, build: { mac: dsh, win: dsh } })
  assert.throws(() => Dsh.source(root), /Incomplete/)
  write(
    root,
    desktop + "dsh-runtime.mjs",
    [
      'export const DSH_VERSION = "' + pin.version + '"',
      'export const DSH_REVISION = "' + pin.commit + '"',
      'export const WINDOWS_CU_REVISION = "' + pin.windowsCu + '"',
    ].join("\n"),
  )
  write(root, desktop + "computer-identity.json", pin.identity)
  write(root, desktop + "build/" + pin.identity.icon, "icon")
  assert.deepEqual(Dsh.source(root), pin)
  const config = {
    version: "0.3.40-beta.1",
    studioCommit: "a".repeat(40),
    engineCommit: "b".repeat(40),
    engineVersion: "3.3.34-beta.17",
    workspace: root,
    outputDir: root + "-out",
    releaseNotesFile: root + ".md",
    otaNotesFile: root + "-ota.md",
    channel: "beta",
    updateBaseUrl: "https://example.com/ota/beta",
  }
  const opts = { computerRuntimeVersion: "0.3.5-integration.3", dsh: pin }
  const data = renderWorkflow(config, opts)
  assert.equal(data.split("prepare-dsh.cjs").length, 3)
  assert(data.includes(pin.windowsCu) && data.includes("submodules: true") && data.includes("10.0.405"))
  assert(data.includes("lemon7Cy/dfcode-computer-use") && data.includes("Launch-VsDevShell.ps1"))
  assert(!data.includes("@@"))
  assert.throws(() => renderWorkflow(config, { ...opts, computerRuntimeVersion: "0.3.x" }))
  assert.throws(() => renderWorkflow(config, { ...opts, dsh: { ...pin, windowsCu: "main" } }))
  assert.throws(() => renderWorkflow(config, { ...opts, dsh: { ...pin, commit: "a".repeat(40) } }))
})

function fixture(t, os) {
  const dir = temp(t),
    win = os === "win32",
    source = path.join(dir, "stage"),
    out = path.join(dir, "out")
  const target = win ? "win32-x64" : "darwin-arm64"
  const receipt = {
    version: pin.version,
    commit: pin.commit,
    target,
    sources: {},
    ...(win ? { windowsCu: pin.windowsCu } : {}),
  }
  for (const name of ["cua", win ? "cua-windows" : "cua-macos", "cua-mcp", "cua-animations", "app-cast"]) {
    const dir = modules + "/dsh-" + name
    write(source, dir + "/src/a.ts", "sample")
    write(source, dir + "/package.json", { version: pin.version, name: "@deepseek-ai/dsh-" + name })
    receipt.sources[name] = sha("a.ts\0sample\0")
  }
  for (const file of [
    "LICENSE.node.txt",
    base + "/lib/bin.js",
    modules + "/dsh-app-cast/lib/index.js",
    "frames/index.mjs",
    "frames/prebuilds/" + target + "/frame-forwarding.node",
  ])
    write(source, file, "data")
  let helper
  if (win) {
    helper = winNative + "/dsh-cua-windows.exe"
    for (const name of ["CuaProtocol.dll", "dsh-cua-windows.exe.config", "System.Text.Json.dll"])
      write(source, winNative + "/" + name, "dep")
    write(source, modules + "/dsh-app-cast/native/bin/win32-x64/dsh-app-cast-helper.exe", "cast")
    write(source, base + "/node_modules/koffi/package.json", "{}")
  } else {
    const id = pin.identity
    const app = id.name + ".app/Contents/"
    helper = app + "MacOS/" + id.executable
    write(source, app + "Helpers/" + id.companion, "cast")
    write(source, app + "Info.plist", {
      CFBundleName: id.name,
      CFBundleDisplayName: id.name,
      CFBundleExecutable: id.executable,
      CFBundleIdentifier: id.bundleId,
      CFBundleIconFile: id.icon,
    })
    write(source, app + "Resources/" + id.icon, "icon")
    for (const name of ["deepseek-harness", "cua-driver", "frame-forwarding"])
      write(source, app + "Resources/LICENSE." + name, "notice")
  }
  for (const [key, file] of Object.entries({
    helper,
    node: win ? "node.exe" : "node",
    access: modules + "/dsh-cua/lib/index.js",
    animator: modules + "/dsh-cua-animations/native/bin/" + target + "/dsh-cua-animator" + (win ? ".exe" : ""),
  })) {
    write(source, file, key)
    receipt[key] = sha(key)
  }
  write(source, "studio-runtime.json", receipt)
  fs.cpSync(source, out, { recursive: true })
  const check = (expected) =>
    Dsh.verifyResources(out, os, pin, {
      ...(expected ? { expected } : { stage: source }),
      isMachO: () => false,
      readInfo: (file) => JSON.parse(fs.readFileSync(file, "utf8")),
      display: (file) =>
        "Identifier=" + (file.endsWith(pin.identity.executable) ? pin.identity.bundleId : pin.identity.companionId),
    })
  return { source, out, check, helper, receipt, target }
}
for (const os of ["darwin", "win32"])
  test(os + " requires the exact DSH pins, provider tree, capture and signed handoff evidence", (t) => {
    const f = fixture(t, os),
      proof = f.check()
    const expected = { dsh: { ...pin, target: f.target } }
    Dsh.verifyBuild(expected, { ...expected, assets: proof })
    assert.throws(() => Dsh.verifyBuild(expected, expected), /receipt/)
    assert.throws(() => Dsh.verifyBuild(expected, { ...expected, assets: proof, version: "another" }), /provenance/)
    assert.deepEqual(f.check(proof), proof)
    write(f.out, "untracked.data", "unexpected")
    assert.throws(() => f.check(), /inventory/)
    fs.unlinkSync(path.join(f.out, "untracked.data"))
    write(f.out, f.helper, "other")
    assert.throws(() => f.check(), /resource changed/)
    assert.throws(() => f.check(proof), /handoff differs/)
    write(f.out, f.helper, "helper")
    write(f.out, "studio-runtime.json", { ...f.receipt, [os === "win32" ? "windowsCu" : "commit"]: "0".repeat(40) })
    assert.throws(() => f.check(), /mismatch/)
    write(f.out, "studio-runtime.json", f.receipt)
    write(f.out, modules + "/dsh-cua/src/a.ts", "other")
    assert.throws(() => f.check(), /source hash/)
  })

test("trusted vendor preservation is bound to path, full bytes, publisher and policy", () => {
  const vendor = require("../assets/dsh-windows-vendors.json")
  const file = path.resolve("stage/resources/dsh/node.exe")
  const [publisher, hash] = vendor["node.exe"]
  assert.equal(pinnedDshVendor(file, hash, publisher, true), true)
  assert.equal(pinnedDshVendor(file, "a".repeat(64), publisher, true), false)
  assert.equal(pinnedDshVendor(file, hash, "Example", true), false)
  assert.equal(pinnedDshVendor(path.resolve("other/node.exe"), hash, publisher, true), false)
  const dll = Object.keys(vendor).find((name) => vendor[name][0] === ".NET")
  assert(!pinnedDshVendor(path.resolve("stage/resources/dsh", dll), vendor[dll][1], ".NET", false))
})

test("only IL-only AnyCPU DLLs from the staged provider can use an I386 header", (t) => {
  const file = path.join(temp(t), "dep.dll")
  const buf = Buffer.alloc(1536)
  buf.write("MZ")
  buf.writeUInt32LE(128, 60)
  buf.write("PE\0\0", 128)
  buf.writeUInt16LE(0x14c, 132)
  buf.writeUInt16LE(1, 134)
  buf.writeUInt16LE(224, 148)
  buf.writeUInt16LE(0x2000, 150)
  buf.writeUInt16LE(0x10b, 152)
  buf.writeUInt32LE(16, 244)
  buf.writeUInt32LE(4096, 360)
  buf.writeUInt32LE(72, 364)
  buf.write(".text", 376)
  buf.writeUInt32LE(1024, 384)
  buf.writeUInt32LE(4096, 388)
  buf.writeUInt32LE(1024, 392)
  buf.writeUInt32LE(512, 396)
  buf.writeUInt32LE(72, 512)
  buf.writeUInt32LE(4192, 520)
  buf.writeUInt32LE(32, 524)
  buf.write("BSJB", 608)
  const read = (flags) => {
    buf.writeUInt32LE(flags, 528)
    fs.writeFileSync(file, buf)
    return PE.inspectPe(file)
  }
  const name = "resources/dsh/" + winNative + "/dep.dll"
  PE.verifyArchitecture(read(1), name)
  PE.verifyArchitecture(read(1), "win-unpacked/" + name)
  assert.throws(() => PE.verifyArchitecture(read(1), "resources/dep.dll"), /architecture/)
  for (const flags of [0, 3, 0x20001, 0x11])
    assert.throws(() => PE.verifyArchitecture(read(flags), name), /architecture/)
  buf.write("NOPE", 608)
  assert.throws(() => PE.verifyArchitecture(read(1), name), /architecture/)
})

test("macOS rejects a mismatched display name, stale icon, additional helper or CI signing identity", (t) => {
  const f = fixture(t, "darwin"),
    id = pin.identity,
    app = id.name + ".app/Contents/"
  const proof = f.check()
  const name = path.join(f.out, app, "Info.plist")
  const info = JSON.parse(fs.readFileSync(name))
  fs.writeFileSync(name, JSON.stringify({ ...info, CFBundleDisplayName: "Other" }))
  assert.throws(() => f.check(), /identity/)
  fs.writeFileSync(name, JSON.stringify(info))
  write(f.out, app + "Resources/" + id.icon, "unrelated")
  assert.throws(() => f.check(), /icon/)
  write(f.out, app + "Resources/" + id.icon, "icon")
  write(f.out, "old.app/Contents/Info.plist", "old")
  assert.throws(() => f.check(), /additional application/)
  const expected = { dsh: { ...pin, target: f.target } }
  proof.identifiers[f.helper] = "other.identifier"
  assert.throws(() => Dsh.verifyBuild(expected, { ...expected, assets: proof }), /identifiers/)
})
