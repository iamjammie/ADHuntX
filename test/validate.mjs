// Offline validation for ADHuntX.html. No dependencies: node test/validate.mjs
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

const html = readFileSync("ADHuntX.html", "utf8");
const readme = readFileSync("README.md", "utf8");
const errors = [];
const warnings = [];

// 1. Every inline script parses.
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);
if (!scripts.length) errors.push("no inline <script> found");
const dir = mkdtempSync(join(tmpdir(), "adhuntx-"));
scripts.forEach((src, i) => {
  const f = join(dir, `script${i}.js`);
  writeFileSync(f, src);
  try { execFileSync(process.execPath, ["--check", f], { stdio: "pipe" }); }
  catch (e) { errors.push(`inline script ${i} has a syntax error:\n${e.stderr}`); }
});

// 2. Single file, offline: nothing is loaded from the network.
const external = [...html.matchAll(/<(?:script|link|img|iframe|audio|video|source)\b[^>]*\b(?:src|href)=["'](https?:)?\/\/[^"']+/gi)].map(m => m[0]);
if (external.length) errors.push(`external resources loaded:\n  ${external.join("\n  ")}`);
for (const api of ["fetch(", "XMLHttpRequest", "WebSocket(", "sendBeacon(", "EventSource("]) {
  if (scripts.some(s => s.includes(api))) errors.push(`network API in use: ${api}`);
}

// 3. Rule inventory: declared rules + ACL-right rules, unique, each with a compliance mapping.
const all = scripts.join("\n");
const start = all.indexOf("const RULES=");
if (start < 0) errors.push("RULES registry not found");
let depth = 0, end = -1;
for (let i = all.indexOf("[", start); i < all.length; i++) {
  if (all[i] === "[") depth++;
  else if (all[i] === "]" && --depth === 0) { end = i; break; }
}
const declared = [...all.slice(start, end).matchAll(/id:\s*"(ADX-[A-Z]+-\d+)"/g)].map(m => m[1]);
const aclMap = all.match(/const map=\{genericall:[\s\S]*?\};/);
// Several directory rights can map to the same ACL rule, so de-duplicate.
const aclRules = aclMap ? [...new Set([...aclMap[0].matchAll(/"(ADX-ACL-\d+)"/g)].map(m => m[1]))] : [];
if (!aclRules.length) errors.push("ACL-right rule map not found");
const rules = [...declared, ...aclRules];
const dupes = rules.filter((id, i) => rules.indexOf(id) !== i);
if (dupes.length) errors.push(`duplicate rule ids: ${[...new Set(dupes)].join(", ")}`);

const referenced = new Set([...all.matchAll(/ADX-[A-Z]+-\d+/g)].map(m => m[0]));
const orphans = [...referenced].filter(id => !rules.includes(id));
if (orphans.length) warnings.push(`ids with metadata but no rule that emits them: ${orphans.join(", ")}`);
for (const id of rules) {
  if (!new RegExp(`"${id}":\\{pillar:`).test(all)) errors.push(`${id} has no compliance mapping`);
}

// 4. The published rule count matches the code.
const n = new Set(rules).size;
const readmeN = Number((readme.match(/\*\*(\d+) assessment rules\*\*/) || [])[1]);
const chipN = Number((html.match(/>(\d+) assessment rules</) || [])[1]);
if (readmeN !== n) errors.push(`README says ${readmeN} assessment rules, code has ${n}`);
if (chipN !== n) errors.push(`app chip says ${chipN} assessment rules, code has ${n}`);

warnings.forEach(w => console.log(`WARN  ${w}`));
if (errors.length) { errors.forEach(e => console.error(`FAIL  ${e}`)); process.exit(1); }
console.log(`OK    ${scripts.length} script(s) parse, no network use, ${n} rules (${declared.length} declared + ${aclRules.length} ACL-right)`);
