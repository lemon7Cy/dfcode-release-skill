"use strict"
const test = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const os = require("node:os")
const path = require("node:path")
const { spawnSync } = require("node:child_process")
const { createHash } = require("node:crypto")
const U = require("../scripts/mac-utils.cjs")
const Fuses = require("../scripts/fuses.cjs")
const S = require("../scripts/sign-macos.cjs")
const F = require("../scripts/finalize-macos.cjs")
const M = require("../scripts/mac-release.cjs")
const { symlinkOrSkip } = require("./platform-support.cjs")

function directory(t) { const result = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "mac-helper-test-"))); t.after(() => fs.rmSync(result, { recursive: true, force: true })); return result }

test("single ignore callback preserves Engine skip; libraries receive empty entitlements", (t) => {
  const root = directory(t), app = path.join(root, "Test.app"), library = path.join(app, "test.dylib"), engine = path.join(app, "engine"), main = path.join(app, "main"), resource = path.join(app, "image.png")
  fs.mkdirSync(app)
  for (const file of [library, engine, main]) fs.writeFileSync(file, Buffer.from("cffaedfe00000000", "hex"))
  fs.writeFileSync(resource, "not native")
  const opts = S.signingOptions(app, engine, { apps: [app], entrypoints: new Set([main, engine]) }, () => ({ stdout: "Mach-O 64-bit executable arm64" }))
  assert.equal(typeof opts.ignore, "function"); assert(!Array.isArray(opts.ignore))
  assert(opts.ignore(engine)); assert(opts.ignore(resource)); assert(!opts.ignore(library)); assert(!opts.ignore(app))
  assert.deepEqual(opts.optionsForFile(library).entitlements, [])
  assert.deepEqual(opts.optionsForFile(main).entitlements, U.ENTITLEMENTS)
  assert.deepEqual(opts.optionsForFile(app).entitlements, U.ENTITLEMENTS)
})

test("identity selection requires a unique valid Team match", () => {
  const team = "TESTTEAM01", identity = "A".repeat(40), other = "B".repeat(40)
  const config = { mac: { teamId: team, identity: "" } }
  const line = (hash) => `  1) ${hash} "Developer ID Application: Fixture (${team})"`
  assert.equal(S.selectIdentity(config, () => ({ stdout: line(identity) })).fingerprint, identity)
  assert.throws(() => S.selectIdentity(config, () => ({ stdout: `${line(identity)}\n${line(other)}` })), /Expected one/)
  assert.equal(S.selectIdentity({ mac: { ...config.mac, identity: other } }, () => ({ stdout: `${line(identity)}\n${line(other)}` })).fingerprint, other)
})

test("Gatekeeper disabled or override does not become full verification", () => {
  const accepted = () => ({ exitCode: 0, stdout: "", stderr: "accepted\nsource=Notarized Developer ID" })
  assert.equal(F.assess("fixture.app", "execute", "disabled", accepted).fullyVerified, false)
  assert.equal(F.assess("fixture.app", "execute", "enabled", accepted).fullyVerified, true)
  assert.equal(F.assess("fixture.app", "execute", "enabled", () => ({ exitCode: 0, stdout: "", stderr: "accepted (override)\nsource=Notarized Developer ID" })).fullyVerified, false)
})

test("tree digest does not follow framework symlink loops and rejects escaping links", (t) => {
  const root = directory(t), source = path.join(root, "source"), copy = path.join(root, "copy")
  fs.mkdirSync(source); fs.writeFileSync(path.join(source, "file"), "body")
  if (!symlinkOrSkip(t, ".", path.join(source, "Current"), "dir")) return
  fs.cpSync(source, copy, { recursive: true, verbatimSymlinks: true })
  assert.deepEqual(U.treeDigest(source), U.treeDigest(copy))
  fs.symlinkSync("../", path.join(source, "escape"))
  assert.throws(() => U.treeDigest(source), /escapes application/)
})

test("output protection refuses nonempty directories without altering their files", (t) => {
  const root = directory(t), nonempty = path.join(root, "nonempty")
  fs.mkdirSync(nonempty); fs.writeFileSync(path.join(nonempty, "preserve"), "user bytes")
  assert.throws(() => U.ensureEmpty(nonempty), /non-empty/)
  assert.equal(fs.readFileSync(path.join(nonempty, "preserve"), "utf8"), "user bytes")
})

test("output protection refuses symlink ancestors", (t) => {
  const root = directory(t), target = path.join(root, "target"), linked = path.join(root, "linked")
  fs.mkdirSync(target)
  if (!symlinkOrSkip(t, target, linked, "dir")) return
  assert.throws(() => U.ensureEmpty(path.join(linked, "new"), true), /Symlink/)
})

test("trash is restricted to owned work; unregister happens before trash", (t) => {
  const root = directory(t), config = { outputDir: root }, work = path.join(root, ".work.noindex/mac/run"), app = path.join(work, "app/Test.app")
  fs.mkdirSync(app, { recursive: true })
  U.markOwnedWork(config, work)
  const calls = []
  assert.throws(() => U.trashWork(config, root, () => {}), /must be beneath/)
  const result = U.trashWork(config, work, (command, args) => { calls.push([command, args]); if (command === "/usr/bin/trash") fs.renameSync(args[0], path.join(root, "mock-trash")); return { exitCode: 0, stdout: "", stderr: "" } })
  assert.equal(result.appsUnregistered, 1); assert.equal(calls[0][0], "/usr/sbin/lsof"); assert(calls[1][0].endsWith("lsregister")); assert.equal(calls[2][0], "/usr/bin/trash")
  assert(fs.existsSync(work))
})

test("cleanup refuses unowned or open work files", (t) => {
  const root = directory(t), config = { outputDir: root }, work = path.join(root, ".work.noindex/mac/run")
  fs.mkdirSync(work, { recursive: true })
  assert.throws(() => U.trashWork(config, work, () => {}), /ENOENT/)
  U.markOwnedWork(config, work)
  assert.throws(() => U.trashWork(config, work, () => ({ exitCode: 0, stdout: `p123\nn${work}/open-file\n`, stderr: "" })), /in use/)
})

test("noindex App already absent from LaunchServices can still be moved to Trash", (t) => {
  const root = directory(t), config = { outputDir: root }, work = path.join(root, ".work.noindex/mac/run"), app = path.join(work, "Test.app")
  fs.mkdirSync(app, { recursive: true }); U.markOwnedWork(config, work)
  const result = U.trashWork(config, work, (command, args) => {
    if (command.endsWith("lsregister")) return { exitCode: 1, stdout: `failed to scan ${app}: -10814\n from spotlight`, stderr: "" }
    if (command === "/usr/bin/trash") fs.renameSync(args[0], path.join(root, "mock-trash"))
    return { exitCode: 0, stdout: "", stderr: "" }
  })
  assert.equal(result.unregister[0].status, "already-unregistered")
})

test("help works without config and without side-effecting programs", () => {
  for (const script of ["sign-macos", "finalize-macos", "mac-release"]) {
    const result = spawnSync(process.execPath, [path.join(__dirname, `../scripts/${script}.cjs`), "--help"], { encoding: "utf8", env: { PATH: "", HOME: os.homedir() } })
    assert.equal(result.status, 0, result.stderr); assert.match(result.stdout, /Usage:/)
  }
})

test("generated filenames and feed checks use configured versions and channels", (t) => {
  const root = directory(t), config = { version: "9.8.7-rc.4", channel: "beta" }, names = U.names(config)
  assert.equal(names.feed, "beta-mac.yml"); assert.match(names.dmg, /9\.8\.7-rc\.4/)
  const feed = { version: config.version, releaseNotes: "fixture", path: names.zip, sha512: "zip", files: [{ url: names.zip, sha512: "zip", size: 1 }, { url: names.dmg, sha512: "dmg", size: 2 }] }
  const file = path.join(root, "feed"); fs.writeFileSync(file, JSON.stringify(feed))
  const expected = { [names.zip]: { size: 1, sha512: "zip" }, [names.dmg]: { size: 2, sha512: "dmg" } }
  F.verifyFeed(config, file, expected, "fixture", { load: JSON.parse })
  feed.files[0].size = 3; fs.writeFileSync(file, JSON.stringify(feed))
  assert.throws(() => F.verifyFeed(config, file, expected, "fixture", { load: JSON.parse }))
})

test("default driver mode stops after read-only preflight without writing or running commands", async (t) => {
  const root = directory(t), config = { outputDir: path.join(root, "not-created") }
  const report = await M.macRelease(config, { check: () => ({ plan: { version: "9.8.7" } }), run() { throw Error("unexpected execution") } })
  assert.equal(report.status, "planned"); assert.equal(report.execute, false); assert(!fs.existsSync(config.outputDir))
})

test("input binding rejects modified expanded App bytes before normalization", (t) => {
  const root = directory(t), app = path.join(root, ".work.noindex/mac/run/DFCode.app"), archive = path.join(root, "unsigned-ci/input.zip"), notes = path.join(root, "notes.md")
  fs.mkdirSync(app, { recursive: true }); fs.mkdirSync(path.dirname(archive)); fs.mkdirSync(path.join(root, "reports"))
  fs.writeFileSync(path.join(app, "file"), "original"); fs.writeFileSync(archive, "archive fixture"); fs.writeFileSync(notes, "fixture notes")
  const config = { version: "9.8.7", studioCommit: "a".repeat(40), engineCommit: "b".repeat(40), engineVersion: "1.2.3", outputDir: root, otaNotesFile: notes, mac: {} }
  const reportFile = path.join(root, "reports/verify-ci.json")
  fs.writeFileSync(reportFile, JSON.stringify({ status: "verified", version: config.version, source: { studioCommit: config.studioCommit, engineCommit: config.engineCommit, engineVersion: config.engineVersion }, artifacts: [{ path: archive, sha256: U.hash(archive), kind: "full-ota", target: { platform: "darwin", arch: "arm64" } }] }))
  const binding = { status: "ci-input-bound", configBinding: U.configBinding(config), archive, archiveSha256: U.hash(archive), verifyCiSha256: U.hash(reportFile), appTree: U.treeDigest(app) }
  S.validateInputBinding(config, app, binding)
  fs.writeFileSync(path.join(app, "file"), "modified")
  assert.throws(() => S.validateInputBinding(config, app, binding), /Expanded App differs/)
})

test("signing options restore each Computer Use binary's code-signing identifier", (t) => {
  const { signingOptions } = require("../scripts/sign-macos.cjs")
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "dfcode-ids-")))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  for (const name of ["engine", "helper", "addon"]) fs.writeFileSync(path.join(root, name), "x")
  const options = signingOptions(root, path.join(root, "engine"), { apps: [], entrypoints: new Set() }, undefined, new Map([[path.join(root, "helper"), "ai.dfcode.studio.computer-use"]]))
  assert.deepEqual(options.optionsForFile(path.join(root, "helper")).additionalArguments, ["--identifier", "ai.dfcode.studio.computer-use"])
  assert.equal(options.optionsForFile(path.join(root, "addon")).additionalArguments, undefined)
})

test("ASAR integrity and declared fuses are read from the App, and a change is refused", (t) => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "dfcode-asar-")))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const app = path.join(root, "X.app"), resources = path.join(app, "Contents/Resources")
  fs.mkdirSync(resources, { recursive: true })
  const header = Buffer.from('{"files":{}}'), prefix = Buffer.alloc(16)
  prefix.writeUInt32LE(4, 0); prefix.writeUInt32LE(header.length + 8, 4); prefix.writeUInt32LE(header.length + 4, 8); prefix.writeUInt32LE(header.length, 12)
  fs.writeFileSync(path.join(resources, "app.asar"), Buffer.concat([prefix, header]))
  const digest = createHash("sha256").update(header).digest("hex")
  const plist = { parse: (text) => JSON.parse(text) }
  const command = (_, args) => ({ stdout: fs.readFileSync(args[args.length - 1], "utf8") })
  fs.writeFileSync(path.join(app, "Contents/Info.plist"), JSON.stringify({ ElectronAsarIntegrity: { "Resources/app.asar": { algorithm: "SHA256", hash: digest } } }))
  assert.deepEqual(U.verifyAsarIntegrity(app, plist, command), { "Resources/app.asar": digest })
  fs.appendFileSync(path.join(resources, "app.asar"), "")
  const bytes = fs.readFileSync(path.join(resources, "app.asar")); bytes[20] ^= 1; fs.writeFileSync(path.join(resources, "app.asar"), bytes)
  assert.throws(() => U.verifyAsarIntegrity(app, plist, command), /ASAR integrity mismatch/)
  fs.writeFileSync(path.join(app, "Contents/Info.plist"), "{}")
  assert.equal(U.verifyAsarIntegrity(app, plist, command), null)

  const framework = path.join(app, "Contents/Frameworks/Electron Framework.framework")
  fs.mkdirSync(framework, { recursive: true })
  fs.writeFileSync(path.join(framework, "Electron Framework"), Buffer.concat([Buffer.alloc(64), Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"), Buffer.from([1, 8]), Buffer.from("10001101"), Buffer.alloc(64)]))
  const fuses = U.electronFuses(app)
  assert.equal(fuses.RunAsNode, 0x31); assert.equal(fuses.EnableNodeOptionsEnvironmentVariable, 0x30); assert.equal(fuses.OnlyLoadAppFromAsar, 0x31)
  Fuses.assertDeclaredFuses({ runAsNode: true, enableNodeOptionsEnvironmentVariable: false, onlyLoadAppFromAsar: true }, fuses)
  Fuses.assertDeclaredFuses(undefined, fuses)
  assert.throws(() => Fuses.assertDeclaredFuses({ runAsNode: false }, fuses), /runAsNode is not off/)
  assert.throws(() => Fuses.assertDeclaredFuses({ madeUp: true }, fuses), /Unknown Electron fuse/)
})

test("DFCode 0.3.40 Engine identity survives certificate renewal but not a Team or identifier change", () => {
  const good = { teamId: "XN5ZRPT7L5", identifier: "dfcode" }
  U.checkEngineTeam(good.teamId)
  U.verifyEngineIdentity(good)
  assert.throws(() => U.checkEngineTeam("OTHERTEAM1"), /Team ID/)
  assert.throws(() => U.verifyEngineIdentity({ ...good, identifier: "dfcode-local" }), /identifier/)
  assert.throws(() => U.verifyEngineIdentity({ ...good, teamId: "OTHERTEAM1" }), /Team ID/)
  const probe = text => U.signature("fixture/dfcode", good.teamId, () => ({ stdout: text, stderr: "" }))
  const identity = "TeamIdentifier=XN5ZRPT7L5\nIdentifier=dfcode\nAuthority=Developer ID Application: Example (XN5ZRPT7L5)"
  assert.throws(() => probe(identity), /timestamp/)
  assert.throws(() => probe(identity + "\nTimestamp=Today\nSignature=adhoc"), /Developer ID/)
  U.verifyEngineIdentity(probe(identity + "\nTimestamp=Today"))
})

test("the tool reads ZIP metadata without an Electron extract-zip installation", async t => {
  const root = directory(t), file = path.join(root, "blank.zip")
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50)
  fs.writeFileSync(file, end)
  assert.deepEqual(await U.inspectZip(root, file), [])
})
