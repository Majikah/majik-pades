/** Validate the zero-filled padding after one DER value in PDF Contents. */
export function assertPdfContentsZeroPadding(
  contents: Uint8Array,
  derLength: number,
  label = "PDF Contents",
): void {
  if (
    !(contents instanceof Uint8Array) ||
    !Number.isSafeInteger(derLength) ||
    derLength <= 0 ||
    derLength > contents.length
  ) {
    throw new TypeError(label + " does not contain a complete DER value.");
  }
  for (let index = derLength; index < contents.length; index += 1) {
    if (contents[index] !== 0) {
      throw new TypeError(label + " padding must contain only zero octets.");
    }
  }
}
