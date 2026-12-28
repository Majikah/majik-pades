/** Parse CMS through the canonical bounded CMS codec. */
export { decodeCmsSignedData as parseCmsSignedData } from "../cms/codec.js";
export {
  validatePadesCmsStructure as validateParsedPAdESCms,
} from "../cms/validate.js";
