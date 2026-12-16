// Post-build: split the inlined Nym worker blob out of the lazy chunk.
//
// @nymproject/mix-tunnel inlines its WASM worker as one ~18 MB base64
// string literal inside the dynamically-imported chunk. A single file
// that size cannot be pushed through the GitHub MCP push_files tool
// (HTTP 413 above ~6 MB), so we extract the literal into 3 MB
// worker-partN.txt files next to the chunk and replace the literal with
// a top-level-await fetch that reassembles it. The chunk stays lazy:
// parts are fetched only when the shielded runtime is first imported,
// i.e. on the first shielded request, never on page load.
//
// Fails loudly if the expected shape is not found, so a silent upstream
// change cannot ship a broken or unsplit build unnoticed.

import { readdirSync, readFileSync, writeFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const assetsDir = new URL('../dist/assets/', import.meta.url).pathname;
const PART_SIZE = 3_000_000;
const MIN_BLOB = 1_000_000;

const jsFiles = readdirSync(assetsDir).filter((f) => f.endsWith('.js'));
let patched = 0;

for (const file of jsFiles) {
  const path = join(assetsDir, file);
  if (statSync(path).size < MIN_BLOB) continue;
  const src = readFileSync(path, 'utf8');

  // Longest base64 string literal in the chunk is the worker blob.
  // Manual scan: a regex over an 18 MB literal blows the stack.
  const isB64 = (c) =>
    (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
    (c >= '0' && c <= '9') || c === '+' || c === '/' || c === '=';
  let best = null;
  for (let i = 0; i < src.length; i += 1) {
    const quote = src[i];
    if (quote !== '"' && quote !== "'" && quote !== '`') continue;
    let j = i + 1;
    while (j < src.length && isB64(src[j])) j += 1;
    if (src[j] === quote && j - i - 1 >= MIN_BLOB) {
      const len = j - i - 1;
      if (!best || len > best[1].length) {
        best = [src.slice(i, j + 1), src.slice(i + 1, j)];
        best.index = i;
      }
      i = j;
    }
  }
  if (!best) {
    console.error(`split-worker: ${file} is ${statSync(path).size} bytes but no worker blob literal found. Upstream shape changed — refusing to ship unsplit.`);
    process.exit(1);
  }

  const blob = best[1];
  const parts = [];
  for (let i = 0; i < blob.length; i += PART_SIZE) {
    parts.push(blob.slice(i, i + PART_SIZE));
  }
  parts.forEach((part, i) => {
    writeFileSync(join(assetsDir, `worker-part${i + 1}.txt`), part);
  });

  const names = parts.map((_, i) => `"worker-part${i + 1}.txt"`).join(',');
  const replacement =
    `(await (async()=>{const ps=await Promise.all([${names}]` +
    `.map(x=>fetch(new URL("./"+x,import.meta.url)).then(r=>{if(!r.ok)throw new Error("shielded runtime part failed: "+x+" HTTP "+r.status);return r.text()})));` +
    `return ps.join("")})())`;

  writeFileSync(path, src.slice(0, best.index) + replacement + src.slice(best.index + best[0].length));
  console.log(`split-worker: ${file} blob ${(blob.length / 1e6).toFixed(1)} MB -> ${parts.length} parts, chunk now ${(statSync(path).size / 1e3).toFixed(0)} KB`);
  patched += 1;
}

if (patched === 0) {
  console.error('split-worker: no chunk over 1 MB found. Did the build change? Refusing to assume success.');
  process.exit(1);
}
