import type { PAdESProfileId } from "../pades/profiles.js";

/** Effectful operations required to advance a validated PAdES document level. */
export type PAdESUpgradeStep =
  | "request-signature-timestamp"
  | "acquire-validation-material"
  | "append-validation-data"
  | "append-archival-timestamp";

/** A pure plan; services/providers perform the actual signing and augmentation. */
export interface PAdESUpgradePlan {
  readonly currentProfile: PAdESProfileId;
  readonly targetProfile: PAdESProfileId;
  readonly steps: readonly PAdESUpgradeStep[];
  readonly requiresIncrementalUpdates: true;
}

const PROFILE_RANK: Readonly<Record<PAdESProfileId, number>> = Object.freeze({
  "B-B": 0,
  "B-T": 1,
  "B-LT": 2,
  "B-LTA": 3,
});

/**
 * Plan missing PAdES evidence steps from a profile level already established by
 * validation. A caller-supplied label is not proof of current conformance.
 */
export function planPAdESUpgrade(
  currentProfile: PAdESProfileId,
  targetProfile: PAdESProfileId,
): PAdESUpgradePlan {
  if (
    !Object.prototype.hasOwnProperty.call(PROFILE_RANK, currentProfile) ||
    !Object.prototype.hasOwnProperty.call(PROFILE_RANK, targetProfile)
  ) {
    throw new TypeError("Unknown PAdES profile supplied to upgrade planning.");
  }
  if (PROFILE_RANK[targetProfile] < PROFILE_RANK[currentProfile]) {
    throw new RangeError("PAdES upgrade planning cannot downgrade a profile.");
  }

  const steps: PAdESUpgradeStep[] = [];
  if (PROFILE_RANK[currentProfile] < 1 && PROFILE_RANK[targetProfile] >= 1) {
    steps.push("request-signature-timestamp");
  }
  if (PROFILE_RANK[currentProfile] < 2 && PROFILE_RANK[targetProfile] >= 2) {
    steps.push("acquire-validation-material", "append-validation-data");
  }
  if (PROFILE_RANK[currentProfile] < 3 && PROFILE_RANK[targetProfile] >= 3) {
    steps.push("append-archival-timestamp");
  }
  return Object.freeze({
    currentProfile,
    targetProfile,
    steps: Object.freeze(steps),
    requiresIncrementalUpdates: true,
  });
}
