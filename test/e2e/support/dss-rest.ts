const MAX_DSS_UPLOAD_BYTES = 64 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const DSS_VALIDATION_PATH = "/services/rest/validation/validateSignature";

export interface DssSignatureCheck {
  readonly intact: boolean;
  readonly valid: boolean;
}

export interface DssValidationReportSummary {
  readonly signatureCount: number;
  readonly cryptographicSignatures: readonly DssSignatureCheck[];
  readonly raw: unknown;
}

/**
 * Submit a PDF to an explicitly configured local DSS REST endpoint.
 *
 * Set PADES_DSS_VALIDATION_URL to the full
 * /services/rest/validation/validateSignature endpoint. This helper never
 * targets the European Commission public demo implicitly.
 *
 * The test root is generated per run. DSS may report an untrusted path unless
 * the local server is configured to trust that root; this helper therefore
 * extracts the independent basic cryptographic-integrity checks separately
 * from the global certificate qualification / trust indication.
 */
export async function validateWithDss(input: {
  readonly endpoint: string;
  readonly signedPdf: Uint8Array;
  readonly signedPdfName: string;
}): Promise<DssValidationReportSummary> {
  const endpoint = new URL(input.endpoint);
  if (endpoint.protocol !== "http:" && endpoint.protocol !== "https:") {
    throw new TypeError("The DSS validation endpoint must use HTTP or HTTPS.");
  }
  if (endpoint.username.length > 0 || endpoint.password.length > 0) {
    throw new TypeError("Do not embed credentials in the DSS validation URL.");
  }
  const isLoopback =
    endpoint.hostname === "localhost" ||
    endpoint.hostname === "127.0.0.1" ||
    endpoint.hostname === "[::1]" ||
    endpoint.hostname === "::1";
  if (!isLoopback && process.env.PADES_DSS_ALLOW_REMOTE !== "1") {
    throw new TypeError(
      "DSS uploads are restricted to loopback hosts; set PADES_DSS_ALLOW_REMOTE=1 to explicitly authorize a remote validation service.",
    );
  }
  if (!endpoint.pathname.endsWith(DSS_VALIDATION_PATH)) {
    throw new TypeError(
      "DSS endpoint must end with " + DSS_VALIDATION_PATH + ".",
    );
  }
  if (
    !(input.signedPdf instanceof Uint8Array) ||
    input.signedPdf.length === 0 ||
    input.signedPdf.length > MAX_DSS_UPLOAD_BYTES
  ) {
    throw new RangeError("The PDF sent to DSS must be non-empty and within the E2E upload limit.");
  }
  if (
    typeof input.signedPdfName !== "string" ||
    input.signedPdfName.length === 0 ||
    input.signedPdfName.length > 128
  ) {
    throw new TypeError("A bounded signed PDF filename is required.");
  }

  const payload = {
    signedDocument: {
      name: input.signedPdfName,
      bytes: Buffer.from(input.signedPdf).toString("base64"),
    },
  };
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(60_000),
  });
  if (!response.ok) {
    const responseBytes = await readBoundedResponse(response, 2048);
    const responseText = new TextDecoder("utf-8").decode(responseBytes);
    throw new Error(
      "DSS validation failed with HTTP " +
        response.status +
        ": " +
        responseText.slice(0, 2048),
    );
  }

  const responseBytes = await readBoundedResponse(response, MAX_RESPONSE_BYTES);
  if (responseBytes.length === 0) {
    throw new RangeError("DSS returned an empty validation report.");
  }
  const decoded = new TextDecoder("utf-8", { fatal: true }).decode(responseBytes);
  const parsed: unknown = JSON.parse(decoded);
  if (!isRecord(parsed)) {
    throw new TypeError("DSS returned a non-object validation report.");
  }

  const diagnosticData = readObjectProperty(parsed, "DiagnosticData", "diagnosticData");
  const simpleReport = readObjectProperty(parsed, "SimpleReport", "simpleReport");
  const detailedReport = readObjectProperty(parsed, "DetailedReport", "detailedReport");
  if (!diagnosticData || !simpleReport || !detailedReport) {
    throw new TypeError(
      "DSS did not return DiagnosticData, SimpleReport, and DetailedReport.",
    );
  }

  const rawSignatures = readProperty(diagnosticData, "Signature", "signature");
  if (!Array.isArray(rawSignatures) || rawSignatures.length === 0) {
    throw new TypeError("DSS diagnostic data did not contain any PDF signatures.");
  }

  const signatureEntries: unknown[] = rawSignatures;
  const cryptographicSignatures: DssSignatureCheck[] = [];
  for (const signature of signatureEntries) {
    if (!isRecord(signature)) {
      throw new TypeError("DSS returned a malformed diagnostic signature entry.");
    }
    const basicSignature = readObjectProperty(
      signature,
      "BasicSignature",
      "basicSignature",
    );
    if (!basicSignature) {
      throw new TypeError("DSS did not report basic cryptographic signature checks.");
    }
    const intact = readProperty(basicSignature, "SignatureIntact", "signatureIntact");
    const valid = readProperty(basicSignature, "SignatureValid", "signatureValid");
    if (typeof intact !== "boolean" || typeof valid !== "boolean") {
      throw new TypeError("DSS returned incomplete cryptographic signature results.");
    }
    cryptographicSignatures.push(Object.freeze({ intact, valid }));
  }

  return Object.freeze({
    signatureCount: rawSignatures.length,
    cryptographicSignatures: Object.freeze(cryptographicSignatures),
    raw: parsed,
  });
}

async function readBoundedResponse(
  response: Response,
  maxBytes: number,
): Promise<Uint8Array> {
  if (!response.body) {
    throw new TypeError("DSS returned no response body.");
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const result = await reader.read();
      if (result.done) break;
      totalBytes += result.value.length;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new RangeError("DSS validation report exceeds the configured response limit.");
      }
      chunks.push(new Uint8Array(result.value));
    }
  } finally {
    reader.releaseLock();
  }

  const output = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.length;
  }
  return output;
}

function readProperty(
  record: Record<string, unknown>,
  pascalCase: string,
  camelCase: string,
): unknown {
  return record[pascalCase] ?? record[camelCase];
}

function readObjectProperty(
  record: Record<string, unknown>,
  pascalCase: string,
  camelCase: string,
): Record<string, unknown> | undefined {
  const value = readProperty(record, pascalCase, camelCase);
  return isRecord(value) ? value : undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
