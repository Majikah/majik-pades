/** Convert an unknown thrown value into stable diagnostic text. */
export function errorToMessage(
  error: unknown,
  fallback = "Unknown provider or parsing error.",
): string {
  return error instanceof Error ? error.message : fallback;
}
