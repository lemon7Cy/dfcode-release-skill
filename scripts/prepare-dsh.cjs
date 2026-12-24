// Executed only by the unsigned build on a clean runner. Keep Node used
// by the CI toolchain separate from the exact Node runtime shipped in DSH.
"use strict"
const fs = require("node:fs")
const path = require("node:path")
const assert = require("node:assert/strict")
const { execFileSync } = require("node:child_process")
const { createHash } = require("node:crypto")
const { source, releases, nodeArchives, nodeVersion } = require("./dsh.cjs")

function download(url, dest, algorithm, expected) {
  assert(!fs.existsSync(dest), "Refusing to overwrite a DSH download")
  execFileSync(
    process.platform === "win32" ? "curl.exe" : "curl",
    [
      "--fail",
      "--silent",
      "--show-error",
      "--location",
      "--proto",
      "=https",
      "--retry",
      "2",
      "--max-time",
      "240",
      "--output",
      dest,
      url,
    ],
    { stdio: "inherit" },
  )
  const result = createHash(algorithm)
    .update(fs.readFileSync(dest))
    .digest(algorithm === "sha512" ? "base64" : "hex")
  assert.equal(result, expected, "Unexpected DSH input digest: " + path.basename(dest))
}

function prepare(workspace, temp, output) {
  const pin = source(workspace)
  assert(pin && ["darwin-arm64", "win32-x64"].includes(process.platform + "-" + process.arch), "Unsupported DSH stage")
  const win = process.platform === "win32"
  const prefix = fs.mkdtempSync(path.join(temp, "dsh-"))
  const [target, suffix, digest] = nodeArchives[process.platform]
  const folder = "node-v" + nodeVersion + "-" + target
  const archive = folder + "." + suffix
  download("https://nodejs.org/dist/v" + nodeVersion + "/" + archive, path.join(prefix, archive), "sha256", digest)
  execFileSync(win ? "tar.exe" : "tar", ["-xf", archive], { cwd: prefix, stdio: "inherit" })
  const runtime = path.join(prefix, folder)
  const node = path.join(runtime, win ? "node.exe" : "bin/node")
  assert.equal(execFileSync(node, ["--version"], { encoding: "utf8" }).trim(), "v" + nodeVersion)
  const tarball = path.join(prefix, "dsh.tgz")
  download(
    "https://registry.npmjs.org/@deepseek-ai/dsh/-/dsh-" + pin.version + ".tgz",
    tarball,
    "sha512",
    releases[pin.version].integrity.replace(/^sha512-/, ""),
  )
  const cliBase = path.join(prefix, "cli")
  const npm = path.join(runtime, win ? "" : "lib", "node_modules/npm/bin/npm-cli.js")
  execFileSync(
    node,
    [
      npm,
      "install",
      "--global",
      "--prefix",
      cliBase,
      "--registry=https://registry.npmjs.org",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      tarball,
    ],
    { cwd: prefix, stdio: "inherit", timeout: 600000 },
  )
  const cli = path.join(cliBase, win ? "" : "lib", "node_modules/@deepseek-ai/dsh")
  const modules = path.join(cli, "node_modules/@deepseek-ai")
  for (const name of ["", "dsh-cua-mcp", "dsh-cua-animations", win ? "dsh-cua-windows" : "dsh-cua-macos", "dsh-app-cast"]) {
    const pkg = JSON.parse(fs.readFileSync(path.join(name ? path.join(modules, name) : cli, "package.json"), "utf8"))
    assert.equal(pkg.version, pin.version, "Installed DSH module mismatch: " + name)
  }
  const vars = { STUDIO_DSH_ROOT: cli, STUDIO_DSH_NODE: node }
  if (win) {
    const cu = path.join(workspace, ".release-cu")
    const rev = execFileSync("git", ["-C", cu, "rev-parse", "HEAD"], { encoding: "utf8" }).trim()
    assert.equal(rev, pin.windowsCu, "Unexpected Windows CU source")
    const sub = execFileSync("git", ["-C", path.join(cu, "upstream/deepseek-harness"), "rev-parse", "HEAD"], {
      encoding: "utf8",
    }).trim()
    assert.equal(sub, pin.commit, "Unexpected Windows DSH gitlink")
    require("./windows-animator.cjs").verifySource(cu)
    vars.DFCODE_CU_ROOT = cu
  }
  for (const [key, value] of Object.entries(vars)) {
    assert(path.isAbsolute(value) && !/[\r\n]/.test(value))
    fs.appendFileSync(output, key + "=" + value + "\n")
  }
}
if (require.main === module) prepare(process.cwd(), process.env.RUNNER_TEMP, process.env.GITHUB_ENV)
module.exports = { prepare }
