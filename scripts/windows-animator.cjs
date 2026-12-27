// Shared by the unsigned Windows runner and the signing host. The Animator is
// net48/x64. Only its exact reviewed pure-IL dependencies may be AnyCPU.
"use strict"
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const { createHash } = require("node:crypto")
const review = require("../assets/animator-net48.json")
const vendors = require("../assets/dsh-windows-vendors.json")

const native = "node_modules/@deepseek-ai/dsh/node_modules/@deepseek-ai/dsh-cua-animations/native/"
const bin = native + "bin/win32-x64/"
const exe = "dsh-cua-animator.exe"
const libraries = { ...review.unsigned }
for (const [file, [, digest]] of Object.entries(vendors)) {
  if (!file.startsWith(bin)) continue
  const name = file.slice(bin.length)
  assert(!Object.hasOwn(libraries, name), "Conflicting animator signing policy: " + name)
  libraries[name] = digest
}
assert.equal(Object.keys(libraries).length, 17, "Incomplete animator library review")
for (const [name, digest] of Object.entries(libraries)) {
  assert(/^[A-Za-z0-9.]+\.dll$/.test(name) && /^[a-f0-9]{64}$/.test(digest), "Invalid animator review: " + name)
}
const unsignedFiles = Object.freeze({ ...libraries, [exe]: review.exe, [exe + ".config"]: review.config })
const hashes = { patch: review.patch, lock: review.lock }
const digest = file => createHash("sha256").update(fs.readFileSync(file)).digest("hex")
const json = file => JSON.parse(fs.readFileSync(file, "utf8"))

function isManagedLibrary(file) {
  const prefix = (file.startsWith("resources/app.asar.unpacked/dsh/") ? "resources/app.asar.unpacked/dsh/" : "resources/dsh/") + bin
  return file.startsWith(prefix) && Object.hasOwn(libraries, file.slice(prefix.length))
}

function verifySource(cu) {
  const dir = path.join(cu, "upstream/windows")
  const pin = json(path.join(dir, "animator-freeze.json")).sha256
  assert.equal(digest(path.join(dir, "animator-net48.patch")), review.patch, "Unreviewed animator patch")
  assert.equal(pin.patch, review.patch, "Animator source pin mismatch")
  assert.equal(pin.lock, review.lock, "Animator NuGet pin mismatch")
  assert.equal(pin.candidateExe, review.exe, "Animator binary pin mismatch")
  assert.deepEqual(pin.files, unsignedFiles, "Animator freeze differs from signing review")
}

function verifyInventory(files, receipt) {
  assert.deepEqual(receipt.windowsAnimator, hashes, "Animator patch or lock mismatch")
  assert.equal(receipt.animator, review.exe, "Unreviewed animator executable")
  assert.deepEqual(files, unsignedFiles, "Unreviewed animator files")
}

function verifyDirectory(root) {
  const dir = path.join(root, bin)
  const deployed = {}
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    assert(entry.isFile(), "Unexpected animator directory or link: " + entry.name)
    if (entry.name === "dsh-cua-animator.json") continue
    assert(Object.hasOwn(unsignedFiles, entry.name), "Unexpected animator file: " + entry.name)
    deployed[entry.name] = digest(path.join(dir, entry.name))
  }
  verifyInventory(deployed, json(path.join(root, "studio-runtime.json")))
  const binary = json(path.join(dir, "dsh-cua-animator.json"))
  assert.equal(binary.platform, "win32-x64")
  assert.equal(binary.sha256, review.exe, "Animator executable receipt mismatch")
  const lock = path.join(root, native, "windows/animator/packages.lock.json")
  assert.equal(digest(lock), review.lock, "Bundled animator NuGet lock mismatch")
  const packages = json(lock).dependencies[".NETFramework,Version=v4.8"]
  for (const name of ["System.Text.Json", "Microsoft.Bcl.AsyncInterfaces", "System.IO.Pipelines", "System.Text.Encodings.Web"])
    assert.equal(packages[name].resolved, review.systemTextJson, "Unexpected animator version: " + name)
}

module.exports = { bin, isManagedLibrary, verifySource, verifyInventory, verifyDirectory }
