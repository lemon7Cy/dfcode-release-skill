# Configuration and Commands

## Locations and Inputs

The skill is a portable Git repository containing `SKILL.md`, scripts and references. It needs Node.js 22+, Git, GitHub CLI (`gh`) already authenticated, and Bun 1.3.14 matching the workflow. The Mac route additionally needs Xcode Command Line Tools, a valid Developer ID Application identity with its private key, and an existing notarytool keychain profile. Windows x64 needs native DigiCert SMCTL, Windows SDK SignTool and PowerShell 7, plus the established local KeyLocker setup. Run `npm ci --ignore-scripts` in the release tool checkout to install its locked ZIP reader (`yauzl`). The selected Studio checkout supplies `js-yaml`, `plist`, `app-builder-lib` and `@electron/osx-sign` after a frozen install. The Windows repackager currently supports the inspected `electron-builder`/`app-builder-lib` 26.15.3 API; other versions require evaluation.

Create a fresh release directory outside the skill. Examples below use `<skill>` for the installed skill directory and `<release>` for a new release workspace. Replace these with actual paths, including quotes around paths containing spaces. Do not save real per-release configs or build outputs inside the skill repository.

```sh
node <skill>/scripts/release.cjs init \
  --studio-commit FULL_STUDIO_SHA \
  --engine-commit FULL_ENGINE_SHA \
  --directory <release> --execute
```

Add `--version 0.2.27` only when that is the actual chosen version, not because it appears in an example. `init` uses read-only GitHub calls and writes `release.config.json` only with `--execute`. It does not build or dispatch. Without a supplied version, inspect the proposed version before continuing. Author the two notes files next; `init` intentionally does not invent release content.

A Studio version such as `0.3.40-beta.1` defaults to channel `beta` and `https://dfcode.cn/ota/beta`. A beta version cannot target `latest`. Check both the channel and the update URL before dispatch. The Engine version does not determine the Studio channel.

Config shape (commit tokens must be replaced with actual 40-character lowercase hashes):

```json
{
  "schemaVersion": 1,
  "attempt": 1,
  "version": "0.2.27",
  "studioRepository": "Xingyuan-Shusuan/Sayreason-studio",
  "studioCommit": "FULL_STUDIO_SHA",
  "engineRepository": "Xingyuan-Shusuan/xingyuanshusuan-dfcode",
  "engineCommit": "FULL_ENGINE_SHA",
  "engineVersion": "RESOLVED_ENGINE_VERSION",
  "buildRepository": "lemon7Cy/dfcode-studio",
  "workspace": "studio-workspace",
  "outputDir": "output",
  "releaseNotesFile": "release-notes.md",
  "otaNotesFile": "ota-notes.md",
  "channel": "latest",
  "updateBaseUrl": "https://www.xingyuanshusuan.com/ota/latest",
  "mac": {
    "teamId": "XN5ZRPT7L5",
    "identity": "",
    "notaryProfile": "DFCodeNotary"
  }
}
```

Relative paths resolve against the config file. An empty identity selects a unique matching Developer ID identity on this Mac. Multiple matches require an explicit SHA-1 fingerprint; a fingerprint and Team ID are public identifiers, never substitutes for exporting private keys. The notary profile is a local keychain reference, not a secret embedded in the file. No credential fields are accepted.

Add the optional `windows` object for actual Windows signing. It is unnecessary for a Mac release or handoff-only plan. For a same-machine CI-to-publication run, set these fields before `prepare` because later commands require the same config fingerprint. Replace these public-identifier placeholders with the intended local certificate and keypair:

```json
{
  "windows": {
    "publisherName": "EXACT_CERTIFICATE_PUBLISHER",
    "certificateSha1": "40_CHARACTER_CERTIFICATE_SHA1",
    "keypairAlias": "KEYLOCKER_KEYPAIR_ALIAS",
    "timestampUrl": "http://timestamp.digicert.com",
    "preserveMicrosoftSignatures": true
  }
}
```

Actual signing requires all three identifiers. Optional `smctlPath`, `signtoolPath` and `powershellPath` select native x64 executables; relative paths resolve against the config. Defaults locate installed SMCTL, Windows SDK SignTool and PowerShell 7 (`DFCODE_LOCAL_PWSH` may select the latter). The SMCTL signer uses `--simple`, so KSP is not required. API keys, passwords and client-certificate/private-key files stay in the established local KeyLocker setup; unknown/credential config fields are rejected. The timestamp URL must be credential-free HTTP(S).

## Build and Collect

```sh
node <skill>/scripts/release.cjs plan --config <release>/release.config.json
node <skill>/scripts/release.cjs prepare --config <release>/release.config.json --execute
node <skill>/scripts/release.cjs dispatch --config <release>/release.config.json --execute
node <skill>/scripts/release.cjs wait --config <release>/release.config.json
node <skill>/scripts/release.cjs collect --config <release>/release.config.json --execute
node <skill>/scripts/windows-release.cjs --config <release>/release.config.json --execute
```

`prepare` requires a new checkout, not an existing dirty worktree. It installs frozen dependencies but does not start an application. The workflow is rendered to a dedicated branch with both application checkouts pinned. The build repository must already expose an active `desktop-installers.yml` workflow in its default branch so GitHub can dispatch that file on the new branch. If bootstrapping a new repository is necessary, obtain authorization for that change rather than modifying its default branch as a hidden workaround.

The build repository's `DFCODE_ENGINE_READ_TOKEN` must have read access to both selected private source repositories. GitHub's ordinary job token cannot normally read unrelated private repositories. Check the secret's presence by name, never print its value. Do not reuse a broad personal token or change repository permissions without authorization.

Required CI output includes per-platform `BUILD-INFO`, full unsigned OTA ZIPs, original metadata and complete Windows signing input. `collect` validates both platforms before writing `reports/verify-ci.json`; the Mac driver refuses unverified or altered input.

Keep config and both notes files unchanged from prepare through dispatch and collect. CI state fingerprints and frozen notes prevent mixing build attempts. If local signing needs revised notes after collection, use a fresh signing config/output with verified immutable CI inputs, `reports/verify-ci.json` and independent current notes; do not reuse CI state under a changed config. Windows signing then binds its own config and both notes hashes for the entire attempt.

For Mac-to-Windows transfer, copy the collected `unsigned-ci` inputs and `reports/verify-ci.json` into a new local output directory. Create a Windows-local config and clean checkout at the same Studio commit with frozen dependencies. The receipt's historical paths do not control actual local archive selection. This handoff supports local signing/delivery; copying or rewriting Mac `state/ci.json` does not establish a valid Windows CI/publication state.

## Computer Use packaging

The selected Studio commit decides how Computer Use (CU) reaches the build. The release operator still supplies only the Studio and Engine commits; changing CU belongs in Studio before a release commit is chosen.

### DSH and Electron 44

Use the Studio commit that carries the corrected `resources` → `.` mapping filtered to `dsh/**/*`. A matcher rooted at `resources/dsh` omits the CLI dependency tree. The private host package continues to provide policy and ownership. Its exact version can include a prerelease suffix such as `0.3.5-integration.3`. The manifest and frozen Bun lock must match.

- **Inputs.** The Studio runtime module pins DSH, its source revision and the Windows CU commit. For this route, `DFCODE_ENGINE_READ_TOKEN` also needs repository read access to `lemon7Cy/dfcode-computer-use`. The Windows job checks out that commit and its pinned public upstream submodule. Confirm permissions separately. Secret names alone cannot establish access.
- **Runners.** Both jobs fetch Node 24.24.0 and the DSH 0.3.0-rc.4 CLI into a fresh runner directory. The bootstrap validates the archive digests, disables npm install scripts and leaves the build toolchain's Node unchanged. Windows uses SDK 10.0.405 and an x64 VS shell. No signing credentials belong on CI.
- **Provenance.** Check BUILD-INFO on both platforms. Host package, DSH helper, platform, authorization code, Chrome files and packaged resource tree are bound to the handoff. Stage mismatches, missing CI evidence and unsupported source revisions stop the build. Electron fuse layout v1 permits exactly eight or nine entries. DSH builds use the nine-entry Electron 44 layout.
- **Mac helper.** Studio compiles the pinned Swift sources into `DFCode Computer Use.app`. Use `packages/desktop/computer-identity.json` for the main and capture executable paths, icon and signing identifiers. The resource check rejects an additional embedded app, a mismatched icon or missing license notices. Upstream package names and licenses stay intact. Temporary development signatures only verify the local build. A change of signing identity can require renewed Accessibility and Screen Recording grants. Check the actual permission owner after install and leave macOS privacy records untouched.
- **Windows animator.** Tool 1.3.2 covers the net48 overlay in CU `960bea1c11e384c052bc8f19d2c18e771734720f` for DSH 0.3.0-rc.4. The overlay retains the pinned upstream commit and sets System.Text.Json and three related assemblies to 11.0.1. Compare the patch, dependency lock, unsigned executable, Windows config and 17 DLLs to `assets/animator-net48.json` and `assets/dsh-windows-vendors.json`. A change to either list needs an independent source and binary review. Rebuild from reviewed sources if a check fails.
- **Mac Engine.** The embedded `dfcode` binary keeps Developer ID Team `XN5ZRPT7L5` and identifier `dfcode` for continuity with 0.3.40. Signing verifies these values after signing the binary, signing the app and stapling.
- **Signing.** Use the same skill revision and selected Studio source on both machines. Preserve the Mac application helper and capture helper identifiers. A Windows PE with an I386 header is accepted under the provider only for managed IL-only AnyCPU libraries. Existing vendor signatures require the reviewed relative path, SHA-256, publisher, timestamp and valid Authenticode trust. Changes to upstream inputs require review of `assets/dsh-windows-vendors.json` before signing. Never generate that file from an unverified signing input.
- **Upgrade.** After a separately authorized installation or OTA test, re-load the exported Chrome extension in a test profile. Validate user consent, focus, cancellation, extension reconnect and one known field write. A resource check alone cannot verify these behaviors.

### Earlier packaging contracts

**Runtime package (Studio from 2026-12-10).** `packages/desktop/package.json` pins `@lemon7cy/computer-use-runtime` to an exact version that `bun.lock` also holds. The package is private on GitHub Packages and carries the host modules, the Developer-ID-signed macOS helper, PiP addon and patched Cua SDK, the Windows helper, and a `manifest.json` listing every file's size and SHA-256. Nothing native is compiled or fetched while packaging.

- **Access.** Studio's `bunfig.toml` reads `GITHUB_PACKAGES_TOKEN` for the `@lemon7cy` scope. Locally, export it before `prepare`: a classic token with `read:packages` only (GitHub Packages' npm registry does not accept fine-grained tokens). The skill does not fall back to `gh auth token`, because the token reaches every dependency's install scripts and the CLI token carries far broader scopes. It is never written to a file or a log. For the frozen Bun install, both CI jobs prefer the dedicated `CU_PACKAGES_READ_TOKEN` (classic, read:packages). If absent, the previous fallback order is retained, first `DFCODE_ENGINE_READ_TOKEN`, then the job token. The job token requires package access for this repository. Other checkout steps do not receive the dedicated package secret. No token is printed or copied to the release metadata. The Chrome icon files referenced by the manifest, and the bundled Feishu ZIP and metadata when present, are checked against the selected Studio input during package verification.
- **Provenance.** `prepare` records, per platform, the package version, the CU source repository and commit, the Windows helper's `builtFrom` commit, and a digest of the platform's file list. BUILD-INFO, the collection receipt and the signing reports carry the same record.
- **macOS check.** The packaged `Resources/computer-use` must hold exactly the manifest's `darwin-arm64` files. Whether a file is a binary is decided from the installed package, never from the packaged file. A binary may differ only by its signature: the bytes between its load commands and its code-signature offset (per slice for a universal binary) must equal the installed package's. Every other file keeps the manifest's bytes.
- **Windows check.** `computer-use/native/dfcode-computer-use.exe` in the unsigned input must be the package's bytes. After signing, the payload comparison holds it, like every PE, to an Authenticode-only change.
- **Code-signing identifiers.** macOS ties Accessibility and Screen Recording grants to a binary's signing identifier. `codesign` replaces a missing `--identifier` with `<file name>-<content hash>`, and electron-builder's ad-hoc pass in CI does exactly that. Mac signing therefore reads each CU binary's identifier from the installed package (for example `ai.dfcode.studio.computer-use`), signs with it, and verifies it afterwards. Without this, every release would look like a new application to macOS and users would have to grant the permissions again.
- **Packaging note.** electron-builder never copies a directory named `node_modules` placed directly under an `extraResources` source, whatever the filter says. Studio copies the Cua SDK from the platform directory with the filter `cua-sdk/**/*` for that reason (Studio PR #337). A commit with the earlier rule fails at macOS signing with `libcua_driver_sdk.dylib: No such file or directory`; do not select such a commit for a release.

**Source lock (Studio before 2026-12-10).** The checkout carries `scripts/computer-use-lock.json` and `scripts/sync-computer-use.mjs`. CI builds the Mac helper, PiP addon and SDK (installing the SDK manifest's Rust toolchain) and downloads the Windows helper asset named in `scripts/computer-use-win-runtime-lock.json` via Studio's fetcher. A checkout that mixes the runtime package with either lock is refused.

## Electron fuses and ASAR integrity

When the selected source declares `build.electronFuses`, the packaged fuse wire must hold exactly those values. Mac reads it from `Electron Framework`; Windows reads it from `DFCode.exe`. Mac also checks every `ElectronAsarIntegrity` record in `Info.plist` against the archive header before and after signing: an app whose record does not match refuses to start. Signing must change neither. A source without these settings makes no claim, and the checks pass.

## Native Signing and Upstream Handoff

```sh
node <skill>/scripts/release.cjs sign --config <release>/release.config.json --execute
# After interruption, inspect state first; both native drivers support resume:
node <skill>/scripts/release.cjs sign --config <release>/release.config.json --execute --resume
node <skill>/scripts/release.cjs publish --config <release>/release.config.json --execute
```

The native driver is selected from `process.platform` and `process.arch`: Mac arm64 signs/notarizes; Windows x64 signs and repackages NSIS. Other platforms do not attempt cross-platform signing. The shared Windows sign command explicitly supplies `--sign`; direct `windows-release.cjs --execute` still only writes a handoff. Direct native signing is `windows-release.cjs --config ... --sign --execute [--resume]`. Without `--execute`, these commands print plans only.

Mac native output lives in `outputDir/delivery/mac`. Windows staging lives in `outputDir/.work.noindex/windows`, delivery in `outputDir/delivery/windows`, state in `outputDir/reports/windows-state.json`, and final evidence in `outputDir/reports/windows-final.json`. Windows `status: finalized` records signing and static delivery checks; it does not claim installation/startup/real OTA acceptance. Read [Windows signing](windows-handoff.md) for the exact supported pipeline, recovery rules and acceptance boundaries.

Publication requires matching local CI state and verifies the native report and current bytes before creating explicitly signed-named installer/Full OTA aliases in the delivery root. Windows aliases are `DFCode-<version>-x64-signed.exe` and `DFCode-<version>-win32-x64-full-ota-signed.zip`; the native Windows installer is named `DFCode-<version>-x64.exe`. Use `publish --execute --unsigned-only` for an explicitly requested build-only handoff. Default native publication requires its final signed report and cannot silently omit signed deliverables.

Publishing defaults to a draft GitHub Release, not Admin. `--publish-release` is separate and may trigger upstream tag workflows, so inspect them and use it only when the user requested publication.

An existing Release with another source or conflicting asset bytes causes a stop. A fresh version is safer than silently clobbering a published build. The skill does not overwrite main, move tags, change billing, delete Actions artifacts or publish production OTA.

## Installing on Windows

Clone the private skill repository with your authenticated GitHub account into the Windows Codex skills directory, then start/reload the relevant Codex session:

```powershell
gh repo clone lemon7Cy/dfcode-release-skill "$HOME\.codex\skills\dfcode-release"
```

On hosts whose Codex configuration uses a different skills directory, use that configured path. Keep only one discoverable copy and preserve existing local changes before updating it. Both native drivers and their tests belong to this same skill repository. Build configurations, output files and credentials stay outside the repository.
