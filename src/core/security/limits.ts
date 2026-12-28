/**
 * Hard security ceilings for public MajikPAdES parsing and utility boundaries.
 *
 * Backend options may lower these limits; callers cannot raise them.
 */
export const SECURITY_LIMITS = Object.freeze({
  maxPdfDocumentBytes: 64 * 1024 * 1024,
  maxPdfIndirectObjects: 100_000,
  maxPdfPages: 10_000,
  maxPdfSignatures: 256,
  maxPdfContentsBytes: 16 * 1024 * 1024,
  maxX509CertificateBytes: 1024 * 1024,
  maxAsn1Bytes: 16 * 1024 * 1024,
  maxAsn1Depth: 64,
  maxAsn1Nodes: 100_000,
  maxUtilityBytes: 64 * 1024 * 1024,
  maxCollectionItems: 4_096,
  maxStreamChunks: 65_536,
  maxPdfFieldNameLength: 256,
  maxPdfFieldTextLength: 1_024,
  maxPdfCoordinateMagnitude: 10_000_000,
  maxDssItemsPerKind: 1_024,
  maxDssTotalBytes: 64 * 1024 * 1024,
  maxTsaRequestBytes: 1024 * 1024,
  maxTsaResponseBytes: 16 * 1024 * 1024,
  maxTsaTimeoutMs: 120_000,
  maxTsaEndpointLength: 2_048,
} as const);
