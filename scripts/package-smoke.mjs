import { access, readFile } from "node:fs/promises";
import assert from "node:assert/strict";
const manifest=JSON.parse(await readFile(new URL("../package.json",import.meta.url),"utf8"));
assert.equal(manifest.name,"@majikah/majik-pades");
const root=await import("@majikah/majik-pades");
const profiles=await import("@majikah/majik-pades/profiles");
const utils=await import("@majikah/majik-pades/utils");
const asn1=await import("@majikah/majik-pades/asn1");
const pdf=await import("@majikah/majik-pades/pdf");
const cms=await import("@majikah/majik-pades/cms");
const adapter=await import("@majikah/majik-pades");
const cantoo=await import("@majikah/majik-pades/adapters/cantoo-pdf-lib");
assert.equal(typeof root.MajikPAdES,"function");
assert.equal(typeof profiles.requirePAdESProfile,"function");
assert.equal(typeof utils.concatBytes,"function");
assert.equal(typeof asn1.strictAsn1Codec.decodeDer,"function");
assert.equal(typeof pdf.validatePdfByteRange,"function");
assert.equal(typeof cms.encodeCmsSignedData,"function");
assert.equal(typeof adapter.CantooPdfBackend,"function");
assert.equal(typeof adapter.createCantooPdfBackend,"function");
assert.equal(typeof cantoo.CantooPdfBackend,"function");
for(const path of ["dist/index.js","dist/index.d.ts","dist/core/pades/profiles.js","dist/core/pades/profiles.d.ts","dist/core/utils/index.js","dist/core/utils/index.d.ts",
"dist/core/asn1/index.js","dist/core/asn1/index.d.ts",
"dist/core/pdf/index.js","dist/core/pdf/index.d.ts",
"dist/core/cms/index.js","dist/core/cms/index.d.ts",
"dist/adapters/cantoo-pdf-lib/index.js","dist/adapters/cantoo-pdf-lib/index.d.ts"]){
 await access(new URL("../"+path,import.meta.url));
}
console.log("MajikPAdES root, profile, utility, ASN.1, PDF, CMS, and optional backend exports resolved.");
