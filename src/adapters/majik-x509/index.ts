/** Public adapters over the published MajikX509 package. */
export {
  MajikX509CertificateProvider,
  NodeX509CertificateProvider,
} from "./certificate-provider.js";
export { MajikX509TrustProvider } from "./trust-provider.js";
export type {
  MajikX509TrustProviderOptions,
  MajikX509RevocationEvidenceVerifier,
} from "./trust-provider.js";
