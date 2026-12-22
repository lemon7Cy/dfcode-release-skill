const test = require("node:test")
const assert = require("node:assert/strict")
const os = require("node:os")
const path = require("node:path")
const { normalizeConfig, releaseNames } = require("../scripts/config.cjs")
function sample() {
  return { version: "0.9.1", studioCommit: "a".repeat(40), engineCommit: "b".repeat(40), engineVersion: "3.5.1", workspace: path.join(os.tmpdir(), "dfcode-test-workspace"), outputDir: path.join(os.tmpdir(), "dfcode-test-output"), releaseNotesFile: "full.md", otaNotesFile: "ota.md" }
}
test("config resolves portable paths and generates internal non-release tags", () => {
  const config = normalizeConfig(sample(), os.tmpdir())
  assert.equal(config.otaNotesFile, path.join(os.tmpdir(), "ota.md"))
  assert.equal(releaseNames(config).draftTag, "internal-studio-v0.9.1-aaaaaaaa-bbbbbbbb")
  assert.equal(config.mac.identity, "")
})
test("ambiguous refs, credentials and overlapping directories are rejected", () => {
  for (const patch of [{ studioCommit: "main" }, { engineCommit: "b".repeat(39) }, { version: "v1.0.0" }, { updateBaseUrl: "https://u:p@example.com/ota" }, { mac: { p8: "secret" } }, { apiKey: "secret" }, { buildRepository: "wbz0429/dfcode-studio" }, { outputDir: sample().workspace }, { workspace: os.homedir() }]) {
    assert.throws(() => normalizeConfig({ ...sample(), ...patch }))
  }
})
test("explicit attempt separates CI recovery without changing source or release tag", () => {
  const first = normalizeConfig(sample()), second = normalizeConfig({ ...sample(), attempt: 2 })
  assert.notEqual(releaseNames(first).branch, releaseNames(second).branch)
  assert.notEqual(releaseNames(first).draftTag, releaseNames(second).draftTag)
  assert.equal(releaseNames(first).upstreamTag, releaseNames(second).upstreamTag)
  assert.equal(first.studioCommit, second.studioCommit)
  assert.throws(() => normalizeConfig({ ...sample(), attempt: -1 }))
})

test("Windows public signing identifiers and optional tool paths have portable defaults", () => {
  const base = os.tmpdir()
  const config = normalizeConfig({ ...sample(), windows: { publisherName: "Example Publisher, Ltd", certificateSha1: "a".repeat(40), keypairAlias: "release_key", signtoolPath: "tools/signtool.exe" } }, base)
  assert.equal(config.windows.certificateSha1, "A".repeat(40))
  assert.equal(config.windows.timestampUrl, "http://timestamp.digicert.com")
  assert.equal(config.windows.preserveMicrosoftSignatures, true)
  assert.equal(config.windows.signtoolPath, path.resolve(base, "tools/signtool.exe"))
  assert.equal(normalizeConfig(sample()).windows, undefined)
  assert.equal(normalizeConfig({ ...sample(), windows: {} }).windows.preserveMicrosoftSignatures, true)
})

test("Windows config rejects credentials, malformed identities and unsafe timestamp URLs", () => {
  for (const windows of [
    [], null, { apiKey: "secret" }, { clientCertificate: "secret.p12" }, { password: "secret" },
    { certificateSha1: "main" }, { publisherName: "bad\nname" }, { keypairAlias: "" },
    { timestampUrl: "https://user:pass@example.com" }, { timestampUrl: "file:///timestamp" },
    { timestampUrl: "https://example.com/?token=secret" }, { preserveMicrosoftSignatures: "false" },
  ]) assert.throws(() => normalizeConfig({ ...sample(), windows }))
})

test("Studio beta versions default to the beta feed and reject a stable target", () => {
  const beta = { ...sample(), version: "0.3.40-beta.1" }
  const config = normalizeConfig(beta)
  assert.equal(config.channel, "beta")
  assert.equal(config.updateBaseUrl, "https://dfcode.cn/ota/beta")
  assert.throws(() => normalizeConfig({ ...beta, channel: "latest" }), /beta/i)
  assert.throws(() => normalizeConfig({ ...beta, updateBaseUrl: "https://dfcode.cn/ota/latest/" }), /beta/i)
  assert.throws(() => normalizeConfig({ ...sample(), channel: "latest", updateBaseUrl: "https://dfcode.cn/ota/beta" }), /channel/i)
  assert.equal(normalizeConfig({ ...beta, updateBaseUrl: "https://test.example.org/ota/beta" }).updateBaseUrl, "https://test.example.org/ota/beta")
  assert.equal(normalizeConfig({ ...sample(), engineVersion: "3.3.34-beta.16" }).channel, "latest")
})
