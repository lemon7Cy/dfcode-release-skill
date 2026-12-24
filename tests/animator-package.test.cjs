"use strict"

const test = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const os = require("node:os")
const review = require("../assets/animator-net48.json")
const vendors = require("../assets/dsh-windows-vendors.json")
const animator = require("../scripts/windows-animator.cjs")
const payload = require("../scripts/windows-payload.cjs")
const signing = require("../scripts/windows-sign.cjs")
const { stageHelpers } = require("../scripts/release.cjs")
const { bin } = animator
const signed = Object.entries(vendors).filter(([name]) => name.startsWith(bin))
const inventory = {
  ...review.unsigned,
  ...Object.fromEntries(signed.map(([name, [, hash]]) => [name.slice(bin.length), hash])),
  "dsh-cua-animator.exe": review.exe,
  "dsh-cua-animator.exe.config": review.config,
}
const receipt = { windowsAnimator: { patch: review.patch, lock: review.lock }, animator: review.exe }

test("Windows CI stages the reviewed net48 inputs and rejects replacement, omission and extras", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "animator-ci-"))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const files = stageHelpers(root)
  for (const file of files) {
    assert(file.startsWith(".github/dfcode-release/"))
    assert(fs.statSync(path.join(root, file)).isFile())
  }
  const dir = path.join(root, ".github/dfcode-release/scripts")
  for (const name of ["computer-use", "prepare-dsh", "windows-animator"]) require(path.join(dir, name + ".cjs"))
  const verifier = require(path.join(dir, "windows-animator.cjs"))
  assert.equal(review.systemTextJson, "11.0.1")
  assert.equal(Object.keys(inventory).length, 19)
  verifier.verifyInventory(inventory, receipt)
  for (const name of Object.keys(inventory)) {
    const missing = { ...inventory }
    delete missing[name]
    assert.throws(() => verifier.verifyInventory(missing, receipt), /Unreviewed/)
    assert.throws(() => verifier.verifyInventory({ ...inventory, [name]: "0".repeat(64) }, receipt), /Unreviewed/)
  }
  assert.throws(() => verifier.verifyInventory({ ...inventory, "extra.dll": review.lock }, receipt), /Unreviewed/)
  assert.throws(() => verifier.verifyInventory(inventory, {}), /patch or lock/)
  assert.throws(() => verifier.verifyInventory(inventory, { ...receipt, animator: review.lock }), /executable/)
  for (const key of ["patch", "lock"]) {
    const windowsAnimator = { ...receipt.windowsAnimator, [key]: "a".repeat(64) }
    assert.throws(() => verifier.verifyInventory(inventory, { ...receipt, windowsAnimator }), /patch or lock/)
  }
})

test("only named net48 libraries can use IL-only AnyCPU, including the signing input prefix", () => {
  const managed = { machine: 0x14c, anyCpu: true }
  for (const name of Object.keys(inventory).filter(name => name.endsWith(".dll"))) {
    const file = "resources/dsh/" + bin + name
    payload.verifyArchitecture(managed, file)
    payload.verifyArchitecture(managed, "win-unpacked/" + file)
    assert.throws(() => payload.verifyArchitecture({ machine: 0x14c, anyCpu: false }, file), /architecture/)
    assert.throws(() => payload.verifyArchitecture({ machine: 0x8664, anyCpu: false }, file), /architecture/)
    assert.throws(() => payload.verifyArchitecture(managed, file.toLowerCase()), /architecture/)
  }
  for (const name of ["Unreviewed.dll", "dsh-cua-animator.exe", "sub/System.Text.Json.dll"])
    assert.throws(() => payload.verifyArchitecture(managed, "resources/dsh/" + bin + name), /architecture/)
})

test("Animator preserves exactly ten approved vendor files, with four updated net462 assemblies", () => {
  assert.equal(signed.length, 10)
  assert.equal(Object.keys(review.unsigned).length, 7)
  for (const [relative, [publisher, hash]] of signed) {
    const file = path.resolve("resources/dsh", relative)
    assert(signing.pinnedDshVendor(file, hash, publisher, true))
    assert(!signing.pinnedDshVendor(file, hash, publisher, false))
    assert(!signing.pinnedDshVendor(file, hash, "Unreviewed", true))
    assert(!signing.pinnedDshVendor(file, "a".repeat(64), publisher, true))
  }
  const helper = bin.replace("dsh-cua-animations/native/bin/win32-x64", "dsh-cua-windows/native/bin/win-x64")
  for (const name of ["System.Text.Json", "Microsoft.Bcl.AsyncInterfaces", "System.IO.Pipelines", "System.Text.Encodings.Web"]) {
    assert.equal(vendors[bin + name + ".dll"][0], ".NET")
    assert.deepEqual(vendors[bin + name + ".dll"], vendors[helper + name + ".dll"])
  }
  for (const file of Object.keys(review.unsigned)) assert(!Object.hasOwn(vendors, bin + file))
})
