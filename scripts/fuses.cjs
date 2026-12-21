"use strict"
// Electron fuses, read the same way on both platforms. The executable (Windows
// DFCode.exe) or framework binary (macOS Electron Framework) holds one sentinel
// followed by the wire: version, count, then one byte per fuse, ASCII '1' on,
// '0' off, 'r' removed.
const assert = require("node:assert/strict")
const fs = require("node:fs")

const SENTINEL = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX")
const NAMES = ["RunAsNode", "EnableCookieEncryption", "EnableNodeOptionsEnvironmentVariable", "EnableNodeCliInspectArguments", "EnableEmbeddedAsarIntegrityValidation", "OnlyLoadAppFromAsar", "LoadBrowserProcessSpecificV8Snapshot", "GrantFileProtocolExtraPrivileges", "WasmTrapHandlers"]
const ON = 0x31, OFF = 0x30, REMOVED = 0x72

// Reads the wire from an open file within [0, end). Returns the sentinel's
// offset, the raw byte values and a name -> byte map.
function readFuseWire(fd, end) {
  const offsets = [], chunk = 1024 ** 2
  let tail = Buffer.alloc(0)
  for (let position = 0; position < end; position += chunk) {
    const bytes = Buffer.alloc(Math.min(chunk, end - position))
    assert.equal(fs.readSync(fd, bytes, 0, bytes.length, position), bytes.length, "Short read while locating Electron fuses")
    const buffer = Buffer.concat([tail, bytes])
    for (let offset = buffer.indexOf(SENTINEL); offset !== -1; offset = buffer.indexOf(SENTINEL, offset + 1)) {
      const absolute = position - tail.length + offset
      if (!offsets.includes(absolute)) offsets.push(absolute)
    }
    tail = buffer.subarray(Math.max(0, buffer.length - SENTINEL.length + 1))
  }
  assert.equal(offsets.length, 1, "Expected exactly one Electron fuse sentinel")
  const start = offsets[0] + SENTINEL.length
  const header = Buffer.alloc(2)
  assert(start + 2 <= end && fs.readSync(fd, header, 0, 2, start) === 2, "Truncated Electron fuse wire")
  assert.equal(header[0], 1, "Unsupported Electron fuse version")
  assert([8, 9].includes(header[1]), "Unexpected Electron fuse count")
  const wire = Buffer.alloc(header[1])
  assert(start + 2 + wire.length <= end && fs.readSync(fd, wire, 0, wire.length, start + 2) === wire.length, "Truncated Electron fuse wire")
  const values = [...wire]
  assert(values.every((value) => [ON, OFF, REMOVED].includes(value)), "Invalid Electron fuse value")
  return { offset: offsets[0], values, byName: Object.fromEntries(NAMES.slice(0, values.length).map((name, index) => [name, values[index]])) }
}

// The fuses the selected source declares (build.electronFuses, camelCase) must
// be packaged with those values. A source without the setting makes no claim.
function assertDeclaredFuses(declared, byName) {
  if (declared === undefined) return
  assert(declared && typeof declared === "object" && !Array.isArray(declared), "Malformed electronFuses in the selected source")
  for (const [name, value] of Object.entries(declared)) {
    const wire = name[0].toUpperCase() + name.slice(1)
    assert(NAMES.includes(wire) && typeof value === "boolean", `Unknown Electron fuse in the selected source: ${name}`)
    assert.equal(byName[wire], value ? ON : OFF, `Electron fuse ${name} is not ${value ? "on" : "off"} in the packaged application`)
  }
}

module.exports = { NAMES, readFuseWire, assertDeclaredFuses }
