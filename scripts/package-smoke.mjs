import { access, readFile } from "node:fs/promises";
import assert from "node:assert/strict";
const manifest=JSON.parse(await readFile(new URL("../package.json",import.meta.url),"utf8"));
assert.equal(manifest.name,"@majikah/majik-pades");
const root=await import("@majikah/majik-pades");
const profiles=await import("@majikah/majik-pades/profiles");
const utils=await import("@majikah/majik-pades/utils");
assert.equal(typeof root.MajikPAdES,"function");
assert.equal(typeof profiles.requirePAdESProfile,"function");
assert.equal(typeof utils.concatBytes,"function");
for(const path of ["dist/index.js","dist/index.d.ts","dist/core/pades/profiles.js","dist/core/pades/profiles.d.ts","dist/core/utils/index.js","dist/core/utils/index.d.ts"]){
  await access(new URL("../"+path,import.meta.url));
}
console.log("MajikPAdES package exports and declaration targets resolved.");
