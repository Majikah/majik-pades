import { describe, expect, it } from "vitest";
import { PADES_PROFILES } from "../../../src/core/pades/profiles.js";
import {
  PADES_PROFILE_REGISTRY,
  getPAdESProfile,
  requirePAdESProfile,
  listPAdESProfiles,
} from "../../../src/core/pades/profile-registry.js";
describe("canonical PAdES profiles", () => {
  it("defines the four cumulative baseline levels for the pinned edition", () => {
    expect(PADES_PROFILES.map((p) => p.id)).toEqual([
      "B-B",
      "B-T",
      "B-LT",
      "B-LTA",
    ]);
    expect(PADES_PROFILES.map((p) => p.extends)).toEqual([
      null,
      "B-B",
      "B-T",
      "B-LT",
    ]);
    expect(
      PADES_PROFILES.every((p) => p.standardEdition === "V1.3.1 (2026-11)"),
    ).toBe(true);
  });
  it("exposes only canonical immutable descriptors and snapshots", () => {
    const first = listPAdESProfiles();
    expect(Object.isFrozen(PADES_PROFILE_REGISTRY)).toBe(true);
    expect(Object.isFrozen(first)).toBe(true);
    expect(first.every(Object.isFrozen)).toBe(true);
    expect(getPAdESProfile("B-T")).toBe(requirePAdESProfile("B-T"));
    expect(first).not.toBe(listPAdESProfiles());
  });
  it("rejects arbitrary identifiers", () => {
    expect(getPAdESProfile("CUSTOM")).toBeUndefined();
    expect(() => requirePAdESProfile("CUSTOM")).toThrow(
      /Unknown PAdES profile/,
    );
  });
});
