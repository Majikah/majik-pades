import { execFile } from "node:child_process";

const MAX_OUTPUT_BYTES = 2 * 1024 * 1024;

export interface PyHankoSignatureResult {
  readonly fieldName: string;
  readonly intact: boolean;
  readonly valid: boolean;
  readonly trusted: boolean;
  readonly bottomLine: boolean;
  readonly revoked: boolean;
  readonly coverage: string | null;
  readonly modificationLevel: string | null;
}

export interface PyHankoValidationResult {
  readonly signatures: readonly PyHankoSignatureResult[];
}

/** Create an independent PAdES-B-B PDF using a separate pyHanko/Ed25519 key. */
export async function signPdfWithPyHanko(input: {
  readonly python: string;
  readonly scriptPath: string;
  readonly sourcePdfPath: string;
  readonly outputPdfPath: string;
  readonly privateKeyPath: string;
  readonly certificatePath: string;
  readonly rootCertificatePath: string;
}): Promise<void> {
  await execute(input.python, [
    input.scriptPath,
    input.sourcePdfPath,
    input.outputPdfPath,
    input.privateKeyPath,
    input.certificatePath,
    input.rootCertificatePath,
  ]);
}

/** Run the independent pyHanko verifier with an explicit, test-only trust root. */
export async function runPyHankoValidation(input: {
  readonly python: string;
  readonly scriptPath: string;
  readonly pdfPath: string;
  readonly rootCertificatePath: string;
}): Promise<PyHankoValidationResult> {
  const { stdout } = await execute(
    input.python,
    [
      input.scriptPath,
      input.pdfPath,
      input.rootCertificatePath,
    ],
  );
  const parsed: unknown = JSON.parse(stdout.trim());
  if (!isRecord(parsed) || !Array.isArray(parsed.signatures)) {
    throw new TypeError("pyHanko returned an unexpected validation report.");
  }

  const signatureEntries: unknown[] = parsed.signatures;
  const signatures: PyHankoSignatureResult[] = [];
  for (const item of signatureEntries) {
    if (
      !isRecord(item) ||
      typeof item.fieldName !== "string" ||
      typeof item.intact !== "boolean" ||
      typeof item.valid !== "boolean" ||
      typeof item.trusted !== "boolean" ||
      typeof item.bottomLine !== "boolean" ||
      typeof item.revoked !== "boolean" ||
      (item.coverage !== null && typeof item.coverage !== "string") ||
      (item.modificationLevel !== null &&
        typeof item.modificationLevel !== "string")
    ) {
      throw new TypeError("pyHanko returned a malformed signature validation entry.");
    }
    signatures.push(Object.freeze({
      fieldName: item.fieldName,
      intact: item.intact,
      valid: item.valid,
      trusted: item.trusted,
      bottomLine: item.bottomLine,
      revoked: item.revoked,
      coverage: item.coverage,
      modificationLevel: item.modificationLevel,
    }));
  }
  return Object.freeze({ signatures: Object.freeze(signatures) });
}

function execute(
  executable: string,
  args: readonly string[],
): Promise<{ readonly stdout: string; readonly stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(
      executable,
      [...args],
      {
        encoding: "utf8",
        windowsHide: true,
        maxBuffer: MAX_OUTPUT_BYTES,
      },
      (error, stdout, stderr) => {
        if (error) {
          reject(new Error(
            executable + " failed: " + (stderr.trim() || error.message),
            { cause: error },
          ));
          return;
        }
        resolve({ stdout, stderr });
      },
    );
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
