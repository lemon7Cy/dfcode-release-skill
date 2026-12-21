// Shared by the pinned CI checkout, the collector and the two offline signing hosts.
"use strict"
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const { createHash } = require("node:crypto")
const { createRequire } = require("node:module")
const { execFileSync } = require("node:child_process")

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex")
const json = (file) => JSON.parse(fs.readFileSync(file, "utf8").replace(/^\uFEFF/, ""))
const hex = (s) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s)
const cli = "node_modules/@deepseek-ai/dsh"
const modules = cli + "/node_modules/@deepseek-ai"
const provider = modules + "/dsh-cua-windows/native/bin/win-x64"
const releases = {
  "0.3.0-rc.4": {
    revision: "22a53e17f6b4c38096bfa655da76c46f2f9887b3",
    integrity: "sha512-oFCpk2UMNSwwVECCq7HIbOD7zwg7z9CXkaDKXhUd00AdsE7fG6WFd4P32AN+qmO+uwvloK5QqHMReu1823p37Q==",
  },
}
const nodeVersion = "24.24.0"
const nodeArchives = {
  darwin: ["darwin-arm64", "tar.gz", "a729e07b7a04780eaf657544ab0a6d6c25a64a06f835cbc4caf50d9fe4126e14"],
  win32: ["win-x64", "zip", "97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc"],
}

function source(workspace) {
  const desktop = path.join(workspace, "packages/desktop")
  if (!fs.existsSync(path.join(desktop, "package.json"))) return null
  const runtime = path.join(desktop, "dsh-runtime.mjs")
  const pkg = json(path.join(desktop, "package.json"))
  const ships = (os) =>
    pkg.build?.[os]?.extraResources?.some(
      (f) => f.from === "resources" && f.to === "." && f.filter?.length === 1 && f.filter[0] === "dsh/**/*",
    )
  if (!fs.existsSync(runtime) && !ships("win") && !ships("mac")) return null
  assert(ships("win") && ships("mac") && fs.existsSync(runtime), "Incomplete DSH platform contract")
  const code = fs.readFileSync(runtime, "utf8")
  const pin = (key) => {
    const match = [...code.matchAll(new RegExp("^export const " + key + ' = "([a-z0-9.-]+)"$', "gm"))]
    assert.equal(match.length, 1, "Missing or ambiguous Studio pin " + key)
    return match[0][1]
  }
  const version = pin("DSH_VERSION"),
    commit = pin("DSH_REVISION"),
    windowsCu = pin("WINDOWS_CU_REVISION")
  assert(
    Object.hasOwn(releases, version) && releases[version].revision === commit,
    "Unreviewed DSH version or revision",
  )
  assert(/^[a-f0-9]{40}$/.test(windowsCu), "Invalid Windows CU commit")
  const electron = pkg.devDependencies?.electron
  assert(/^44\.\d+\.\d+$/.test(electron), "Review the Electron release before staging DSH")
  const identity = json(path.join(desktop, "computer-identity.json"))
  assert.equal(identity.name, "DFCode Computer Use", "Unexpected Mac app name")
  assert.equal(identity.bundleId, "ai.dfcode.studio.computer-use", "Unexpected Mac permission identity")
  assert.equal(identity.companionId, "ai.dfcode.studio.computer-use.capture", "Unexpected Mac capture identity")
  for (const key of ["executable", "companion", "icon"])
    assert(
      typeof identity[key] === "string" && /^dfcode-[a-z.-]+$/.test(identity[key]),
      "Unreviewed Computer Use file name",
    )
  const iconSha256 = hash(fs.readFileSync(path.join(desktop, "build", identity.icon)))
  return { version, commit, windowsCu, electron, nodeVersion, identity, iconSha256 }
}

// Different installations of the same Chrome extension must receive the
// exact selected Studio files, including the Native Messaging relay.
function chrome(workspace) {
  const desktop = path.join(workspace, "packages/desktop")
  const folder = path.join(desktop, "chrome-extension")
  if (!fs.existsSync(folder)) return null
  const names = fs
    .readdirSync(folder)
    .sort()
    .map((f) => "chrome-extension/" + f)
  for (const f of ["manifest.json", "worker.js", "ax.js", "signin.js", "page.js"])
    assert(names.includes("chrome-extension/" + f), "Missing Chrome file: " + f)
  const manifest = json(path.join(folder, "manifest.json"))
  for (const icons of [manifest.icons, manifest.action?.default_icon]) {
    if (icons === undefined) continue
    assert(icons && typeof icons === "object" && Object.keys(icons).length, "Invalid Chrome icon list")
    for (const [size, file] of Object.entries(icons)) {
      assert(/^\d+$/.test(size) && file === "icon-" + size + ".png" && names.includes("chrome-extension/" + file),
        "Missing or invalid Chrome icon for " + size)
      // A text-only Git rule can strip the carriage return from every PNG in a clean checkout.
      const png = fs.readFileSync(path.join(folder, file))
      assert(png.length >= 24 && png.subarray(0, 8).toString("hex") === "89504e470d0a1a0a" &&
        png.readUInt32BE(16) === Number(size) && png.readUInt32BE(20) === Number(size), "Corrupt Chrome icon: " + file)
    }
  }
  names.push("chrome-bridge.mjs", "chrome-native-host.mjs", "chrome-native.mjs", "browser-mcp.mjs")
  for (const name of ["browser-use.mjs", "browser-mcp-registration.mjs", "browser-mcp-adapter.mjs"])
    if (fs.existsSync(path.join(desktop, name))) names.push(name)
  if (fs.existsSync(path.join(desktop, "chrome-setup.mjs"))) names.push("chrome-setup.mjs")
  return {
    version: manifest.version,
    files: Object.fromEntries(names.map((name) => [name, hash(fs.readFileSync(path.join(desktop, name)))])),
  }
}

// Feishu is copied as an extra resource. It is outside the ASAR, so checking
// the extension or native relay cannot establish its presence or identity.
function verifyBridge(workspace, resources) {
  const source = path.join(workspace, "packages/desktop/resources/feishu-bridge")
  if (!fs.existsSync(source)) return
  const { version, file } = json(path.join(source, "bundle.json"))
  assert(typeof version === "string" && /^\d+\.\d+\.\d+[a-z0-9.+-]*$/i.test(version) &&
    file === "dfcode-feishu-setup-" + version + ".zip", "Invalid Feishu bridge manifest")
  for (const name of ["bundle.json", file]) {
    const input = path.join(source, name), output = path.join(resources, "feishu-bridge", name)
    assert(fs.lstatSync(input).isFile() && fs.lstatSync(output).isFile(), "Expected regular Feishu files")
    assert.equal(hash(fs.readFileSync(output)), hash(fs.readFileSync(input)), "Feishu bridge mismatch: " + name)
  }
}

function verifyApp(workspace, resources, cu) {
  verifyBridge(workspace, resources)
  if (!cu.chrome && !cu.dsh) return
  const req = createRequire(path.join(workspace, "packages/desktop/package.json"))
  const builder = createRequire(req.resolve("electron-builder/package.json"))
  const asar = createRequire(builder.resolve("app-builder-lib/package.json"))("@electron/asar")
  const file = path.join(resources, "app.asar")
  const names = { ...cu.chrome?.files }
  if (cu.dsh)
    for (const name of [
      "computer-identity.json",
      "dsh-plugin.mjs",
      "dsh-host.mjs",
      "dsh-runtime.mjs",
      "dsh-preview.mjs",
      "windows-cu-escape.mjs",
    ])
      names[name] = hash(fs.readFileSync(path.join(workspace, "packages/desktop", name)))
  for (const [name, expected] of Object.entries(names)) {
    assert.equal(hash(asar.extractFile(file, name)), expected, "Packaged browser or DSH source mismatch: " + name)
    if (name === "dsh-plugin.mjs" || name === "chrome-native-host.mjs")
      assert.equal(
        hash(fs.readFileSync(path.join(file + ".unpacked", name))),
        expected,
        "Unpacked bridge mismatch: " + name,
      )
  }
}

function files(root) {
  const result = []
  function visit(dir, prefix) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const key = prefix + entry.name,
        file = path.join(dir, entry.name)
      if (entry.isDirectory()) visit(file, key + "/")
      else {
        assert(entry.isFile(), "Unexpected link or special file in DSH: " + key)
        result.push(key)
      }
    }
  }
  assert(fs.lstatSync(root).isDirectory(), "DSH resource directory required")
  visit(root, "")
  return result.sort()
}

function macIdentity(app, identity) {
  return {
    [app + "MacOS/" + identity.executable]: identity.bundleId,
    [app + "Helpers/" + identity.companion]: identity.companionId,
  }
}

function macPlist(file) {
  return JSON.parse(execFileSync("/usr/bin/plutil", ["-convert", "json", "-o", "-", file], { encoding: "utf8" }))
}
function layout(root, platform, pin, readInfo) {
  const win = platform === "win32",
    target = win ? "win32-x64" : "darwin-arm64"
  const required = [
    "LICENSE.node.txt",
    cli + "/lib/bin.js",
    modules + "/dsh-app-cast/lib/index.js",
    modules + "/dsh-cua-mcp/package.json",
    "frames/index.mjs",
    "frames/prebuilds/" + target + "/frame-forwarding.node",
  ]
  let helper, cast
  if (win) {
    helper = provider + "/dsh-cua-windows.exe"
    cast = modules + "/dsh-app-cast/native/bin/win32-x64/dsh-app-cast-helper.exe"
    required.push(
      provider + "/CuaProtocol.dll",
      provider + "/dsh-cua-windows.exe.config",
      provider + "/System.Text.Json.dll",
      cli + "/node_modules/koffi/package.json",
    )
  } else {
    const id = pin.identity
    const app = id.name + ".app/Contents/"
    const info = readInfo(path.join(root, app, "Info.plist"))
    assert(
      info.CFBundleName === id.name &&
        info.CFBundleDisplayName === id.name &&
        info.CFBundleIdentifier === id.bundleId &&
        info.CFBundleExecutable === id.executable &&
        info.CFBundleIconFile === id.icon,
      "Unexpected Mac Computer Use identity",
    )
    assert.equal(
      hash(fs.readFileSync(path.join(root, app, "Resources", id.icon))),
      pin.iconSha256,
      "Wrong Computer Use icon",
    )
    helper = app + "MacOS/" + id.executable
    cast = app + "Helpers/" + id.companion
    required.push(
      app + "Info.plist",
      app + "Resources/LICENSE.deepseek-harness",
      app + "Resources/LICENSE.cua-driver",
      app + "Resources/LICENSE.frame-forwarding",
    )
  }
  const bound = {
    node: win ? "node.exe" : "node",
    helper,
    animator: modules + "/dsh-cua-animations/native/bin/" + target + "/dsh-cua-animator" + (win ? ".exe" : ""),
    access: modules + "/dsh-cua/lib/index.js",
  }
  return { target, bound, cast, required: [...required, ...Object.values(bound), cast] }
}

// CI compares the actual extraResources against the pre-packaging stage.
// The full packaged tree digest is subsequently bound to the signed handoff.
function verifyResources(root, platform, pin, { stage, expected, sameMachO, isMachO, display, readInfo = macPlist }) {
  const info = json(path.join(root, "studio-runtime.json"))
  const { target, bound, cast, required } = layout(root, platform, pin, readInfo)
  for (const key of ["version", "commit"]) assert.equal(info[key], pin[key], "DSH " + key + " mismatch")
  assert.equal(info.target, target, "DSH target mismatch")
  if (platform === "win32") assert.equal(info.windowsCu, pin.windowsCu, "Windows CU pin mismatch")
  const names = files(root)
  for (const key of required) {
    const file = path.join(root, key)
    assert(names.includes(key) && fs.statSync(file).size > 0, "Missing DSH resource " + key)
  }
  const moduleNames = [
    "cua",
    platform === "win32" ? "cua-windows" : "cua-macos",
    "cua-mcp",
    "cua-animations",
    "app-cast",
  ]
  for (const name of moduleNames) {
    const folder = path.join(root, modules, "dsh-" + name)
    const pkg = json(path.join(folder, "package.json"))
    assert.equal(pkg.version, pin.version, "Wrong DSH package version: " + name)
    assert.equal(pkg.name, "@deepseek-ai/dsh-" + name)
    const src = path.join(folder, "src"),
      sum = createHash("sha256")
    for (const rel of files(src))
      sum
        .update(rel + "\0")
        .update(fs.readFileSync(path.join(src, rel)))
        .update("\0")
    assert.equal(sum.digest("hex"), info.sources?.[name], "DSH provider source hash mismatch: " + name)
  }
  const mac = platform === "darwin"
  const app = pin.identity.name + ".app/Contents/"
  if (mac)
    assert(
      !names.some((name) => name.includes(".app/Contents/") && !name.startsWith(app)),
      "An additional application is present in the Computer Use runtime",
    )
  const signatureFile = (name) =>
    mac && (name === app + "CodeResources" || name === app + "_CodeSignature/CodeResources")
  if (stage) {
    assert(!expected, "Ambiguous DSH verification mode")
    assert.deepEqual(
      names.filter((n) => !signatureFile(n)),
      files(stage).filter((n) => !signatureFile(n)),
      "DSH inventory differs from stage",
    )
    for (const [key, relative] of Object.entries(bound))
      assert.equal(
        hash(fs.readFileSync(path.join(stage, relative))),
        info[key],
        "DSH stage differs from receipt: " + key,
      )
  } else assert(expected, "Missing CI-bound DSH resource proof")
  const tree = createHash("sha256")
  for (const name of names) {
    const actual = fs.readFileSync(path.join(root, name))
    tree.update(name + "\0" + hash(actual) + "\0")
    if (!stage || signatureFile(name)) continue
    const originalPath = path.join(stage, name)
    const original = fs.readFileSync(originalPath)
    if (!actual.equals(original))
      assert(
        mac && isMachO(originalPath) && sameMachO(original, actual),
        "DSH resource changed during packaging: " + name,
      )
  }
  const proof = { count: names.length, sha256: tree.digest("hex") }
  if (mac) {
    const identifiers = {}
    for (const name of [bound.helper, cast]) {
      const id = /^Identifier=(.+)$/m.exec(display(path.join(stage || root, name)))?.[1]?.trim()
      assert(id && /^[A-Za-z0-9._-]+$/.test(id), "Missing Mac DSH identity")
      identifiers[name] = id
    }
    if (stage) {
      assert.deepEqual(identifiers, macIdentity(app, pin.identity), "Staged Mac Computer Use signature mismatch")
      proof.identifiers = identifiers
    } else {
      assert.deepEqual(
        Object.keys(expected.identifiers || {}).sort(),
        Object.keys(identifiers).sort(),
        "Mac DSH identifier paths differ",
      )
      proof.identifiers = expected.identifiers
    }
  }
  if (expected) assert.deepEqual(proof, expected, "DSH packaging handoff differs from CI")
  return proof
}

function verifyBuild(expected, actual) {
  if (!expected?.dsh) return assert.deepEqual(actual ?? null, expected, "Computer Use provenance mismatch")
  const { assets, ...source } = actual || {}
  assert.deepEqual(source, expected, "DSH source provenance mismatch")
  assert(Number.isSafeInteger(assets?.count) && assets.count > 0 && hex(assets.sha256), "Missing DSH receipt")
  if (expected.dsh.target === "darwin-arm64") {
    const id = expected.dsh.identity
    assert.deepEqual(
      assets.identifiers,
      macIdentity(id.name + ".app/Contents/", id),
      "Invalid Mac Computer Use identifiers",
    )
  }
}

module.exports = { source, chrome, verifyBridge, verifyApp, verifyResources, verifyBuild, nodeVersion, nodeArchives, releases }
