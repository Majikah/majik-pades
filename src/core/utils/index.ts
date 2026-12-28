/** Bounded, detached byte and stream primitives. */
export { copyBytes, concatBytes, equalBytes } from "./bytes.js";
export { bytesToBase64, base64ToBytes } from "./base64.js";
export { collectBytes } from "./stream.js";

/** Majik Signature-compatible file input normalization. */
export { normalizeToBytes } from "./file.js";
export type { FileLike } from "./file.js";

/** Safe constructors and shared diagnostic formatting. */
export {
  createSigningKeyReference,
  createPdfSignatureFieldOptions,
  createPAdESSignOptions,
} from "./constructors.js";
export { errorToMessage } from "./errors.js";

/** Canonical CMS/PDF payload builders and parsers. */
export * from "./payload.js";
export * from "./parsing.js";

/** Pure snapshot inspection and profile-upgrade planning. */
export { inspectPAdESDocumentSnapshot } from "./inspection.js";
export type { PAdESDocumentInspection } from "./inspection.js";
export { planPAdESUpgrade } from "./upgrades.js";
export type { PAdESUpgradePlan, PAdESUpgradeStep } from "./upgrades.js";

/** Canonical profile lookups; the descriptors remain owned by core/pades. */
export {
  getPAdESProfile,
  requirePAdESProfile,
  listPAdESProfiles,
  isPAdESProfileId,
} from "../pades/profiles.js";
