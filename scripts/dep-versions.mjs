#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Checks that mk/deps/*.mk use the library versions Wireshark itself pins
// (the macOS artifacts in cmake/modules/FetchArtifacts.cmake at the tag of the
// Wireshark version we build).
//
//   node scripts/dep-versions.mjs          exit 1 on any mismatch
//
// Lua is fetched by Wireshark's own build (FETCH_lua), and libffi is not pinned
// by Wireshark, so neither is checked. gpg-error, pcre and libxml2 ship inside
// Wireshark's libgcrypt/glib bundles or come from the OS, so they have no pin.

import fs from "node:fs";

// Wireshark's artifact name -> our package name in mk/deps/
const PINS = {
  glib: "glib",
  "c-ares": "c-ares",
  libgcrypt: "gcrypt",
  nghttp2: "nghttp2",
};
const UNPINNED = ["gpg-error", "pcre", "libxml2"];

const ours = (pkg) => {
  const mk = fs.readFileSync(`mk/deps/${pkg}.mk`, "utf8");
  return mk.match(new RegExp(`^${pkg}_VERSION\\s*:=\\s*(\\S+)`, "m"))?.[1];
};

const wireshark = ours("wireshark");
const url = `https://gitlab.com/wireshark/wireshark/-/raw/v${wireshark}/cmake/modules/FetchArtifacts.cmake`;
const res = await fetch(url);
if (!res.ok) {
  console.error(`dep-versions: cannot fetch ${url}: ${res.status}`);
  process.exit(1);
}
const cmake = await res.text();

let ok = true;
console.log(`Dependency versions vs Wireshark ${wireshark}:`);
for (const [artifact, pkg] of Object.entries(PINS)) {
  // e.g. add_artifact(glib/glib-bundle-2.88.3-1-macos-universal.tar.xz ...)
  const pinned = cmake.match(
    new RegExp(
      `${artifact}/${artifact}(?:-bundle)?-([\\d.]+)-\\d+-macos-universal`
    )
  )?.[1];
  const have = ours(pkg);
  const same = pinned === have;
  ok &&= same;
  console.log(
    `  ${same ? "ok  " : "DIFF"} ${pkg.padEnd(10)} ours ${have}  wireshark ${pinned}`
  );
}
for (const pkg of UNPINNED) {
  console.log(`  --   ${pkg.padEnd(10)} ours ${ours(pkg)}  (not pinned)`);
}
process.exit(ok ? 0 : 1);
