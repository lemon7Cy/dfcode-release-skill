#!/usr/bin/env node
"use strict"

const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const { loadConfig, normalizeConfig } = require("./config.cjs")

const TEMPLATE = path.resolve(__dirname, "../assets/desktop-unsigned.yml")

// computerRuntimeVersion: the exact @lemon7cy/computer-use-runtime version the
// selected Studio commit pins, or "" when it carries no such dependency.
function renderWorkflow(rawConfig, options = {}) {
  const config = normalizeConfig(rawConfig)
  const computerRuntimeVersion = options.computerRuntimeVersion ?? ""
  assert(computerRuntimeVersion === "" || require("./computer-use.cjs").exactVersion(computerRuntimeVersion), "Invalid Computer Use runtime version")
  const dsh = options.dsh
  if (dsh) {
    assert(computerRuntimeVersion && /^[a-f0-9]{40}$/.test(dsh.windowsCu), "DSH requires an exact CU revision")
    assert(require("./dsh.cjs").releases[dsh.version]?.revision === dsh.commit && dsh.commit, "Unreviewed DSH input")
  }
  const replacements = {
    RUN_NAME: `DFCode unsigned v${config.version}`,
    VERSION: config.version,
    STUDIO_REPOSITORY: config.studioRepository,
    STUDIO_COMMIT: config.studioCommit,
    ENGINE_REPOSITORY: config.engineRepository,
    ENGINE_COMMIT: config.engineCommit,
    ENGINE_VERSION: config.engineVersion,
    BUILD_REPOSITORY: config.buildRepository,
    CHANNEL: config.channel,
    UPDATE_BASE_URL: config.updateBaseUrl,
    RELEASE_NOTES: `.release-handoff/docs/releases/studio-v${config.version}.md`,
    OTA_NOTES: `.release-handoff/docs/releases/studio-v${config.version}-ota.md`,
    COMPUTER_RUNTIME_VERSION: computerRuntimeVersion,
    WINDOWS_CU_REVISION: dsh?.windowsCu ?? "",
  }
  for (const [name, value] of Object.entries(replacements)) {
    assert(typeof value === "string" && !value.includes("${{"), `Workflow expression is not allowed in ${name}`)
  }
  const used = new Set()
  const result = fs.readFileSync(TEMPLATE, "utf8").replaceAll("\r\n", "\n").replace(/@@([A-Z_]+)@@/g, (_, name) => {
    assert(Object.hasOwn(replacements, name), `Unknown workflow template field: ${name}`)
    used.add(name)
    return JSON.stringify(replacements[name])
  })
  assert(!result.includes("@@"), "Unresolved workflow template token")
  for (const name of Object.keys(replacements)) assert(used.has(name), `Unused workflow field: ${name}`)
  if (config.windowsOnly) {
    const start = result.indexOf("\n  build-macos:\n")
    const end = result.indexOf("\n  build-windows:\n")
    assert(start > 0 && end > start, "Unexpected job order")
    const win = result.slice(0, start) + result.slice(end)
    assert(!win.includes("macos-") && win.includes("runs-on: windows-2022"))
    return win
  }
  return result
}

function writeWorkflow(config, output, options = {}) {
  const rendered = renderWorkflow(config, options)
  const target = path.resolve(output)
  fs.mkdirSync(path.dirname(target), { recursive: true })
  fs.writeFileSync(target, rendered, { flag: "wx" })
  return target
}

function main(args) {
  const options = {}
  for (let index = 0; index < args.length; index += 2) {
    const key = args[index]
    assert(["--config", "--output"].includes(key) && !Object.hasOwn(options, key), "Usage: render-workflow.cjs --config PATH --output PATH")
    assert(args[index + 1] && !args[index + 1].startsWith("--"), `Missing value for ${key}`)
    options[key] = args[index + 1]
  }
  assert(options["--config"] && options["--output"], "Usage: render-workflow.cjs --config PATH --output PATH")
  // The same Computer Use runtime version prepare passes, read from the checkout.
  const config = loadConfig(options["--config"])
  const computerRuntimeVersion = require("./computer-use.cjs").runtimeDependency(config.workspace) ?? ""
  console.log(writeWorkflow(config, options["--output"], { computerRuntimeVersion, dsh: require("./dsh.cjs").source(config.workspace) }))
}

if (require.main === module) {
  try { main(process.argv.slice(2)) } catch (error) { console.error(error.message); process.exitCode = 1 }
}

module.exports = { renderWorkflow, writeWorkflow }
