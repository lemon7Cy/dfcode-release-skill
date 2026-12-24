// Copied into the pinned workflow checkout so CI and local collection use the same contract.
"use strict"
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const Dsh = require("./dsh.cjs")
const { createHash } = require("node:crypto")
const { createRequire } = require("node:module")
const { execFileSync, spawnSync } = require("node:child_process")

// Studio's selected source determines the packaging contract:
//  - DSH: the private package supplies authorization and desktop ownership,
//    while resources/dsh supplies the separately pinned platform provider.
//  - runtime package (Studio 12-10 on): host modules and built native helpers
//    arrive as the private npm package below; nothing native is compiled or
//    fetched while packaging, and the package's manifest lists every file.
//  - source lock (earlier commits): Studio vendors the source, with a pinned
//    Windows helper asset. Kept so an older commit can still be rebuilt.
const RUNTIME_PACKAGE = "@lemon7cy/computer-use-runtime"
const PLATFORM_DIRECTORY = { darwin: "darwin-arm64", win32: "win32-x64" }
const WINDOWS_HELPER = "native/dfcode-computer-use.exe"

const json = file => JSON.parse(fs.readFileSync(file, "utf8").replace(/^\uFEFF/, ""))
const sha = data => createHash("sha256").update(data).digest("hex")
// A prerelease identifier can be alphanumeric or a canonical decimal number.
// Never accept ranges, tags, paths or arbitrary workflow strings.
function exactVersion(value) {
  if (typeof value !== "string" || value.length > 128) return false
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?$/.exec(value)
  return !!match && !(match[4] ?? "").split(".").some(part => /^0\d+$/.test(part))
}
const commit = value => typeof value === "string" && /^[a-f0-9]{40}$/.test(value)
const digest = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value)

// The exact version the checkout pins, without needing installed dependencies.
function runtimeDependency(workspace) {
  const file = path.join(workspace, "packages/desktop/package.json")
  if (!fs.existsSync(file)) return null
  const version = json(file).dependencies?.[RUNTIME_PACKAGE]
  if (version === undefined) return null
  assert(exactVersion(version), `${RUNTIME_PACKAGE} must be pinned to an exact version, not ${JSON.stringify(version)}`)
  const lock = fs.readFileSync(path.join(workspace, "bun.lock"), "utf8")
  assert(lock.includes(`"${RUNTIME_PACKAGE}@${version}"`), `bun.lock does not pin ${RUNTIME_PACKAGE}@${version}`)
  return version
}

function runtimeRoot(workspace) {
  const desktop = createRequire(path.join(workspace, "packages/desktop/package.json"))
  return path.dirname(desktop.resolve(RUNTIME_PACKAGE + "/package.json"))
}

function safeRelative(name) {
  assert(typeof name === "string" && name && !path.isAbsolute(name) && !name.split("/").some(part => part === "" || part === "." || part === ".."), "Unsafe path in the Computer Use runtime manifest: " + name)
  return name
}

// The package manifest for one platform: source commit and the size and
// SHA-256 of every file that platform's package carries. Needs the frozen
// install; the pinned version alone is available from runtimeDependency().
function runtimeSource(workspace, platform) {
  const root = runtimeRoot(workspace)
  const version = runtimeDependency(workspace)
  const manifest = json(path.join(root, "manifest.json"))
  assert.equal(json(path.join(root, "package.json")).version, version, "Installed Computer Use runtime differs from the pinned version")
  assert.equal(manifest.version, version, "Computer Use runtime manifest version differs from its package")
  assert(commit(manifest.source?.commit) && typeof manifest.source.repository === "string", "Invalid Computer Use runtime source record")
  const directory = PLATFORM_DIRECTORY[platform]
  assert(manifest.platforms?.[directory], `${RUNTIME_PACKAGE}@${version} has no ${directory} runtime`)
  const files = {}
  for (const entry of manifest.files) {
    if (!String(entry.path).startsWith(directory + "/")) continue
    const name = safeRelative(entry.path.slice(directory.length + 1))
    assert(Number.isSafeInteger(entry.bytes) && entry.bytes >= 0 && digest(entry.sha256) && !(name in files), "Invalid Computer Use runtime manifest entry: " + entry.path)
    files[name] = { bytes: entry.bytes, sha256: entry.sha256 }
  }
  assert(Object.keys(files).length > 0, `${RUNTIME_PACKAGE}@${version} lists no ${directory} files`)
  const built = manifest.platforms[directory]
  return { package: RUNTIME_PACKAGE, version, repository: manifest.source.repository, commit: manifest.source.commit,
    // A Windows helper may be reused from an earlier build while its inputs are unchanged.
    ...(platform === "win32" && { builtFrom: built.builtFrom ?? manifest.source.commit, signed: built.signed === true }),
    ...(platform === "darwin" && built.team && { team: built.team }), files }
}

function legacySource(workspace, platform) {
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
      assert(exe && [exe.sha256, runtime.assetSha256].every(digest), "Invalid Windows CU artifact lock")
      if (result?.platform) assert.equal(sourceCommit, result.platform, "Windows CU asset needs rebuilding for the selected source pin")
      if (legacy) assert(digest(runtime.files.find(f => f.path === "dfcode-preview-host.node")?.sha256), "Invalid legacy preview lock")
      result = { ...result, artifact: { repository: runtime.repository, release: runtime.release, asset: runtime.asset,
        assetSha256: runtime.assetSha256, exeSha256: exe.sha256, sourceCommit, ...(legacy && { legacyPreviewSha256: runtime.files.find(f => f.path === "dfcode-preview-host.node")?.sha256 }) } }
    }
  }
  return result ?? null
}

// Computer Use provenance of the checkout for one platform, or null before CU.
// The runtime package must be installed; runtimeDependency() gives the pinned
// version before that.
function source(workspace, platform) {
  assert(["darwin", "win32"].includes(platform), "Invalid CU platform")
  const version = runtimeDependency(workspace)
  if (version === null) return legacySource(workspace, platform)
  for (const stale of ["scripts/computer-use-lock.json", "scripts/sync-computer-use.mjs", "scripts/computer-use-win-runtime-lock.json"])
    assert(!fs.existsSync(path.join(workspace, stale)), `Checkout mixes the Computer Use runtime package with the earlier source lock: ${stale}`)
  const cu = runtimeSource(workspace, platform)
  const chrome = Dsh.chrome(workspace), dsh = Dsh.source(workspace)
  if (chrome) cu.chrome = chrome
  if (dsh) {
    assert(chrome, "DSH builds require the Studio Chrome extension")
    cu.dsh = { ...dsh, target: PLATFORM_DIRECTORY[platform] }
  }
  return cu
}

function packagedMetadata(workspace, resources, pkg) {
  if (pkg) return pkg
  const desktop = createRequire(path.join(workspace, "packages/desktop/package.json"))
  const builder = createRequire(desktop.resolve("electron-builder/package.json"))
  const lib = createRequire(builder.resolve("app-builder-lib/package.json"))
  return JSON.parse(lib("@electron/asar").extractFile(path.join(resources, "app.asar"), "package.json"))
}

const MACHO = new Set(["feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "bebafeca", "cafebabf", "bfbafeca"])
function isMachO(file) {
  const fd = fs.openSync(file, "r")
  try { const bytes = Buffer.alloc(4); return fs.readSync(fd, bytes, 0, 4, 0) === 4 && MACHO.has(bytes.toString("hex")) } finally { fs.closeSync(fd) }
}

// A signed Mach-O differs from another signing of the same binary only in its
// load commands (code-signature and __LINKEDIT sizes) and from the signature's
// offset on. Everything between the load commands and the signature, the code
// and data, must be the same bytes. A universal binary is compared per slice.
function machOSlices(bytes) {
  if (bytes.readUInt32BE(0) === 0xcafebabe) {
    const count = bytes.readUInt32BE(4)
    assert(count > 0 && count <= 8, "Unexpected universal Mach-O slice count")
    return Array.from({ length: count }, (_, index) => ({ cpu: bytes.readUInt32BE(8 + index * 20), offset: bytes.readUInt32BE(16 + index * 20) }))
  }
  return [{ cpu: bytes.readUInt32LE(4), offset: 0 }]
}
function machOBody(bytes, offset) {
  assert.equal(bytes.readUInt32LE(offset), 0xfeedfacf, "Computer Use binary slice is not a 64-bit Mach-O")
  const count = bytes.readUInt32LE(offset + 16), commandsEnd = offset + 32 + bytes.readUInt32LE(offset + 20)
  let cursor = offset + 32, signature
  for (let index = 0; index < count; index++) {
    if (bytes.readUInt32LE(cursor) === 0x1d) signature = offset + bytes.readUInt32LE(cursor + 8)
    cursor += bytes.readUInt32LE(cursor + 4)
  }
  assert(signature !== undefined && signature >= commandsEnd && signature <= bytes.length, "Computer Use binary has no code signature")
  return bytes.subarray(commandsEnd, signature)
}
function sameMachOExceptSignature(original, packaged) {
  const a = machOSlices(original), b = machOSlices(packaged)
  return a.length === b.length && a.every((slice, index) => slice.cpu === b[index].cpu && machOBody(original, slice.offset).equals(machOBody(packaged, b[index].offset)))
}

// The runtime package in a packaged app. Every file its manifest lists for the
// platform is present. A file that is a Mach-O in the installed package may
// differ only by its signature; every other file keeps the manifest's bytes.
// The type comes from the installed package, never from the packaged file, so
// swapping a data file for a binary is caught. root: the installed package.
function verifyRuntimePackage(platform, resources, cu, pkg, root) {
  assert.equal(pkg.computerUseRuntimeVersion, cu.version, "Packaged Computer Use runtime version mismatch")
  assert.equal(pkg.computerUseRevision, cu.commit, "Packaged Computer Use runtime revision mismatch")
  assert.equal(pkg.dependencies?.[RUNTIME_PACKAGE], cu.version, "Packaged app depends on another Computer Use runtime version")
  const packaged = path.join(resources, "computer-use"), installed = path.join(root, PLATFORM_DIRECTORY[platform])
  // Windows packages only the helper, unsigned in CI; macOS the platform's whole tree.
  const expected = platform === "win32" ? { [WINDOWS_HELPER]: cu.files[WINDOWS_HELPER] } : cu.files
  assert(expected[WINDOWS_HELPER] || platform !== "win32", "Computer Use runtime has no Windows helper")
  const binaries = []
  for (const [name, entry] of Object.entries(expected)) {
    const file = path.join(packaged, ...name.split("/")), original = path.join(installed, ...name.split("/"))
    assert(fs.existsSync(file) && fs.lstatSync(file).isFile(), "Packaged app lacks a Computer Use runtime file: " + name)
    assert.equal(sha(fs.readFileSync(original)), entry.sha256, "Installed Computer Use runtime file differs from its manifest: " + name)
    if (platform === "darwin" && isMachO(original)) {
      binaries.push(name)
      assert(sameMachOExceptSignature(fs.readFileSync(original), fs.readFileSync(file)), "Packaged Computer Use binary differs from the runtime beyond its signature: " + name)
      continue
    }
    if (platform === "win32") binaries.push(name)
    assert.equal(sha(fs.readFileSync(file)), entry.sha256, "Packaged Computer Use runtime file differs from its manifest: " + name)
  }
  if (platform === "darwin") {
    const actual = []
    const walk = (directory, prefix) => { for (const item of fs.readdirSync(directory, { withFileTypes: true })) {
      const name = prefix ? prefix + "/" + item.name : item.name
      if (item.isDirectory()) walk(path.join(directory, item.name), name); else actual.push(name)
    } }
    walk(packaged, "")
    assert.deepEqual(actual.sort(), Object.keys(expected).sort(), "Packaged Computer Use resources differ from the runtime manifest")
    assert(binaries.includes("native/dfcode-computer-use"), "Computer Use runtime has no macOS helper")
  }
  return { binaries: binaries.sort() }
}

function verifyLegacyPackage(workspace, platform, resources, cu, pkg) {
  if (cu.shared) {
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

function verifyPackage(workspace, platform, resources, cu, pkg, root, proof) {
  if (!cu) return null
  Dsh.verifyApp(workspace, resources, cu)
  if (cu.dsh) {
    const p = packagedMetadata(workspace, resources, pkg)
    assert.equal(p.computerUseRuntimeVersion, cu.dsh.version, "Packaged DSH runtime version mismatch")
    assert.equal(p.computerUseRevision, cu.dsh.commit, "Packaged DSH source mismatch")
    assert.equal(p.dependencies?.[RUNTIME_PACKAGE], cu.version, "Packaged authorization module mismatch")
    const assets = Dsh.verifyResources(path.join(resources,"dsh"), platform, cu.dsh, {
      ...proof, isMachO, sameMachO:sameMachOExceptSignature, display:displaySignature,
    })
    if (platform === "win32") require("./windows-animator.cjs").verifyDirectory(path.join(resources, "dsh"))
    return { assets }
  }
  if (cu.package) return verifyRuntimePackage(platform, resources, cu, packagedMetadata(workspace, resources, pkg), root ?? runtimeRoot(workspace))
  verifyLegacyPackage(workspace, platform, resources, cu, cu.shared ? packagedMetadata(workspace, resources, pkg) : pkg)
  return null
}

// The code-signing identifier each macOS Computer Use binary carries in the
// runtime package. codesign invents a new one ("<file name>-<content hash>")
// whenever a file is signed again without --identifier, which every packaging
// pass does; macOS ties Accessibility and Screen Recording grants to the
// identifier, so the release signature must put the package's back.
// codesign prints what it displays on standard error.
function displaySignature(file) {
  const result = spawnSync("/usr/bin/codesign", ["--display", "--verbose=2", file], { encoding: "utf8" })
  if (result.error || result.status !== 0) throw new Error("codesign could not read " + file)
  return `${result.stdout}\n${result.stderr}`
}

function macIdentifiers(workspace, cu, display = displaySignature) {
  if (!cu?.package) return {}
  if (cu.dsh) return cu.assets.identifiers
  const root = path.join(runtimeRoot(workspace), PLATFORM_DIRECTORY.darwin)
  const result = {}
  for (const name of Object.keys(cu.files)) {
    const file = path.join(root, ...name.split("/"))
    if (!isMachO(file)) continue
    assert.equal(sha(fs.readFileSync(file)), cu.files[name].sha256, "Installed Computer Use binary differs from its manifest: " + name)
    let text
    try { text = display(file) } catch { throw new Error(`Computer Use runtime binary is not signed: ${name}`) }
    const identifier = /^Identifier=(.+)$/m.exec(text)?.[1]?.trim()
    assert(identifier && /^[A-Za-z0-9._-]+$/.test(identifier), "Unreadable code-signing identifier in the Computer Use runtime: " + name)
    result[name] = identifier
  }
  assert(result["native/dfcode-computer-use"], "Computer Use runtime has no signed macOS helper")
  return result
}

// What a report or BUILD-INFO records: provenance without the per-file list
// (the manifest it came from is pinned by the package version).
function summary(cu) {
  if (!cu?.package) return cu ?? null
  const { files, ...rest } = cu
  const listed = Object.keys(files).sort()
  return { ...rest, fileCount: listed.length, filesSha256: sha(JSON.stringify(listed.map(name => [name, files[name].bytes, files[name].sha256]))) }
}

if (require.main === module) {
  const [platform, resources, receipt] = process.argv.slice(2)
  const cu = source(process.cwd(), platform)
  const proof = verifyPackage(process.cwd(), platform, resources, cu, undefined, undefined,
    { stage: path.join(process.cwd(), "packages/desktop/resources/dsh") })
  if (cu?.dsh) cu.assets = proof.assets
  fs.writeFileSync(receipt, JSON.stringify(summary(cu)) + "\n", { flag: "wx" })
}
module.exports = { exactVersion, RUNTIME_PACKAGE, runtimeDependency, source, summary, verifyPackage, macIdentifiers }
