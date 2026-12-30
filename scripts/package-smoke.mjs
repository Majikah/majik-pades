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
const libpdf=await import("@majikah/majik-pades/adapters/libpdf-core");
assert.equal(typeof root.MajikPAdES,"function");
assert.equal(typeof root.PAdESBaselineService,"function");
assert.equal(typeof root.NodeX509CertificateProvider,"function");
assert.equal(typeof root.MajikX509CertificateProvider,"function");
assert.equal(typeof root.MajikX509TrustProvider,"function");
assert.equal(typeof root.evaluatePAdESBaselineBB,"function");
assert.equal(typeof profiles.requirePAdESProfile,"function");
assert.equal(typeof utils.concatBytes,"function");
assert.equal(typeof utils.normalizeToBytes,"function");
assert.equal(typeof utils.createPAdESSignOptions,"function");
assert.equal(typeof utils.buildPAdESSignedAttributes,"function");
assert.equal(typeof utils.parseCmsSignedData,"function");
assert.equal(typeof utils.inspectPAdESDocumentSnapshot,"function");
assert.equal(typeof utils.planPAdESUpgrade,"function");
assert.equal(typeof root.MajikPAdES.sign,"function");
assert.equal(typeof root.MajikPAdES.signHybrid,"function");
assert.equal(typeof root.MajikPAdES.createCertificateSigningRequest,"function");
assert.equal(typeof root.MajikPAdES.signerFromKey,"function");
assert.equal(typeof root.createPAdESCertificateSigningRequest,"function");
assert.equal(typeof root.createPAdESHybridSigner,"function");
assert.equal(typeof root.MajikPAdES.verify,"function");
assert.equal(typeof asn1.strictAsn1Codec.decodeDer,"function");
assert.equal(typeof pdf.validatePdfByteRange,"function");
assert.equal(typeof cms.encodeCmsSignedData,"function");
assert.equal(typeof adapter.LibPdfBackend,"function");
assert.equal(typeof adapter.createLibPdfBackend,"function");
assert.equal(typeof libpdf.LibPdfBackend,"function");
for(const path of ["dist/index.js","dist/index.d.ts","dist/core/pades/profiles.js","dist/core/pades/profiles.d.ts","dist/core/utils/index.js","dist/core/utils/index.d.ts",
"dist/core/asn1/index.js","dist/core/asn1/index.d.ts",
"dist/core/pdf/index.js","dist/core/pdf/index.d.ts",
"dist/core/cms/index.js","dist/core/cms/index.d.ts",
"dist/adapters/libpdf-core/index.js","dist/adapters/libpdf-core/index.d.ts"]){
 await access(new URL("../"+path,import.meta.url));
}
console.log("MajikPAdES root, account-first FileLike API, profile, utility, ASN.1, PDF, CMS, X.509, and LibPDF backend exports resolved.");
