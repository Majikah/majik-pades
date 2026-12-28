/**
 * Descriptor-based readers for untrusted JavaScript records and arrays.
 * These helpers never invoke caller-defined getters.
 */

/** Read a plain data record, rejecting unknown keys, symbols, accessors and proxies. */
export function readPlainDataRecord(
  input: unknown,
  allowedKeys: readonly string[],
  label = "Input",
): Readonly<Record<string, unknown>> {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError(label + " must be a plain object.");
  }
  let prototype: object | null;
  let descriptors: PropertyDescriptorMap;
  let keys: readonly PropertyKey[];
  try {
    prototype = Object.getPrototypeOf(input) as object | null;
    descriptors = Object.getOwnPropertyDescriptors(input);
    keys = Reflect.ownKeys(input);
  } catch (error: unknown) {
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(label + " must be a plain object.");
  }
  const result: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of keys) {
    if (typeof key !== "string" || !allowedKeys.includes(key)) {
      throw new TypeError(label + " contains an unsupported property.");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError(label + " must not contain accessor properties.");
    }
    result[key] = descriptor.value;
  }
  return Object.freeze(result);
}

/** Snapshot a dense data array, rejecting holes, accessors and custom properties. */
export function readDenseDataArray(
  input: unknown,
  label: string,
  maximum: number,
  required = false,
): readonly unknown[] | undefined {
  if (input === undefined && !required) return undefined;
  if (
    !Number.isSafeInteger(maximum) ||
    maximum < 0 ||
    maximum > 65_536
  ) {
    throw new RangeError("Array maximum must be a bounded non-negative integer.");
  }
  let isArray: boolean;
  try {
    isArray = Array.isArray(input);
  } catch (error: unknown) {
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  if (!isArray) {
    throw new TypeError(label + " must be an array.");
  }
  const array = input as readonly unknown[];
  if (array.length > maximum || (required && array.length === 0)) {
    throw new RangeError(label + " exceeds its configured item limit.");
  }
  let descriptors: Record<string, PropertyDescriptor>;
  let keys: readonly PropertyKey[];
  try {
    descriptors = Object.getOwnPropertyDescriptors(array);
    keys = Reflect.ownKeys(array);
  } catch (error: unknown) {
    throw new TypeError(label + " could not be inspected safely.", { cause: error });
  }
  if (keys.length !== array.length + 1 || !keys.includes("length")) {
    throw new TypeError(label + " must not contain symbol or custom array properties.");
  }
  const values: unknown[] = [];
  for (let index = 0; index < array.length; index += 1) {
    const descriptor = descriptors[String(index)];
    if (!descriptor || !("value" in descriptor)) {
      throw new TypeError(label + " must not contain holes or accessor elements.");
    }
    values.push(descriptor.value);
  }
  return Object.freeze(values);
}
