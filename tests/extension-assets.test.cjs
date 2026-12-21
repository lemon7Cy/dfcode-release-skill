"use strict"
const test = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const os = require("node:os")
const path = require("node:path")
const Dsh = require("../scripts/dsh.cjs")

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "dfcode-extension-input-"))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const desktop = path.join(root, "packages/desktop")
  const ext = path.join(desktop, "chrome-extension")
  fs.mkdirSync(ext, { recursive: true })
  for (const f of ["worker.js", "page.js", "ax.js", "signin.js"]) fs.writeFileSync(path.join(ext, f), f)
  for (const f of ["chrome-bridge.mjs", "chrome-native-host.mjs", "chrome-native.mjs", "browser-mcp.mjs"])
    fs.writeFileSync(path.join(desktop, f), f)
  const manifest = data => fs.writeFileSync(path.join(ext, "manifest.json"), JSON.stringify({ version: "0.4.8", ...data }))
  return { root, desktop, ext, manifest }
}

test("Chrome icons declared by the toolbar and the extension page must be present and content-bound", t => {
  const f = fixture(t)
  f.manifest({ version: "0.4.7" })
  assert.equal(Dsh.chrome(f.root).version, "0.4.7")
  f.manifest({ icons: { 16: "icon-16.png" }, action: { default_icon: { 32: "icon-32.png" } } })
  assert.throws(() => Dsh.chrome(f.root), /Chrome icon/)
  const header = size => {
    const bytes = Buffer.alloc(24)
    bytes.write("89504e470d0a1a0a", "hex")
    bytes.writeUInt32BE(size, 16)
    bytes.writeUInt32BE(size, 20)
    return bytes
  }
  fs.writeFileSync(path.join(f.ext, "icon-16.png"), header(16))
  assert.throws(() => Dsh.chrome(f.root), /Chrome icon/)
  const corrupted = header(32)
  corrupted[4] = 10
  fs.writeFileSync(path.join(f.ext, "icon-32.png"), corrupted)
  assert.throws(() => Dsh.chrome(f.root), /Corrupt Chrome icon/)
  fs.writeFileSync(path.join(f.ext, "icon-32.png"), header(32))
  const digests = Dsh.chrome(f.root).files
  assert.match(digests["chrome-extension/icon-32.png"], /^[a-f0-9]{64}$/)
  fs.appendFileSync(path.join(f.ext, "icon-32.png"), "changed")
  assert.notEqual(digests["chrome-extension/icon-32.png"], Dsh.chrome(f.root).files["chrome-extension/icon-32.png"])
  f.manifest({ icons: { 16: "../other.png" } })
  assert.throws(() => Dsh.chrome(f.root), /Chrome icon/)
})

test("the Feishu bridge resource must match the selected Studio ZIP and metadata", t => {
  const f = fixture(t), resources = path.join(f.root, "resources")
  const check = () => Dsh.verifyBridge(f.root, resources)
  check()
  const src = path.join(f.desktop, "resources/feishu-bridge"), dest = path.join(resources, "feishu-bridge")
  fs.mkdirSync(src, { recursive: true })
  const file = "dfcode-feishu-setup-0.4.5b2.zip"
  fs.writeFileSync(path.join(src, "bundle.json"), JSON.stringify({version:"0.4.5b2",file}))
  fs.writeFileSync(path.join(src, file), "synthetic-zip")
  assert.throws(check)
  fs.cpSync(src, dest, {recursive:true})
  check()
  fs.writeFileSync(path.join(dest, file), "changed")
  assert.throws(check, /Feishu/)
  fs.copyFileSync(path.join(src, file), path.join(dest, file))
  fs.writeFileSync(path.join(dest, "bundle.json"), "{}")
  assert.throws(check, /Feishu/)
  fs.writeFileSync(path.join(src, "bundle.json"), JSON.stringify({version:"0.4.5b2",file:"../foreign.zip"}))
  assert.throws(check, /Feishu/)
})
