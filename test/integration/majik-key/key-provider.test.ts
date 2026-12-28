import { describe, expect, it, vi } from "vitest";
import { MajikKey, KeyId } from "@majikah/majik-key";
import { MajikKeyAdapter } from "../../../src/adapters/majik-key/key-provider.js";

function mockAccount(options: {
  readonly present?: readonly KeyId[];
  readonly locked?: boolean;
  readonly secret?: Uint8Array;
} = {}): MajikKey {
  const present = options.present ?? [KeyId.ED25519, KeyId.ML_DSA_65];
  return {
    fingerprint: "account-fingerprint",
    isLocked: options.locked ?? false,
    hasKey: (id: KeyId) => present.includes(id),
    getPublicKey: vi.fn(() => new Uint8Array([1, 2])),
    getPrivateKey: vi.fn(() => options.secret ?? new Uint8Array([8, 9, 10])),
  } as unknown as MajikKey;
}

describe("MajikKeyAdapter", () => {
  it("copies private bytes for callback use and wipes only its temporary copy", async () => {
    const secret = new Uint8Array([8, 9, 10]);
    const adapter = new MajikKeyAdapter(mockAccount({ secret }));
    const reference = adapter.reference(KeyId.ED25519);
    let callbackBytes: Uint8Array | undefined;

    const value = await adapter.withPrivateKey(reference, async (bytes) => {
      callbackBytes = bytes;
      expect(bytes).not.toBe(secret);
      expect(bytes).toEqual(secret);
      return "ok";
    });

    expect(value).toBe("ok");
    expect(callbackBytes).toEqual(new Uint8Array([0, 0, 0]));
    expect(secret).toEqual(new Uint8Array([8, 9, 10]));
  });

  it("wipes temporary bytes when the callback rejects", async () => {
    const adapter = new MajikKeyAdapter(
      mockAccount({ secret: new Uint8Array([3, 4]) }),
    );
    let temporary: Uint8Array | undefined;

    await expect(
      adapter.withPrivateKey(adapter.reference(KeyId.ED25519), async (bytes) => {
        temporary = bytes;
        throw new Error("operation failed");
      }),
    ).rejects.toThrow("operation failed");
    expect(temporary).toEqual(new Uint8Array([0, 0]));
  });

  it("rejects locked accounts and references from another account", async () => {
    const adapter = new MajikKeyAdapter(mockAccount({ locked: true }));
    const reference = adapter.reference(KeyId.ED25519);

    await expect(adapter.withPrivateKey(reference, async () => 0)).rejects.toThrow(/locked/);
    await expect(
      adapter.getPublicKey({ id: "other-account", keyId: KeyId.ED25519 }),
    ).rejects.toThrow(/different/);
  });

  it("requires both standalone keys before returning hybrid references", () => {
    const adapter = new MajikKeyAdapter(
      mockAccount({ present: [KeyId.ED25519] }),
    );

    expect(() => adapter.hybridReferences()).toThrow(KeyId.ML_DSA_65);
  });

  it("rejects an account missing Ed25519", () => {
    const adapter = new MajikKeyAdapter(
      mockAccount({ present: [KeyId.ML_DSA_65] }),
    );

    expect(() => adapter.hybridReferences()).toThrow(KeyId.ED25519);
  });

  it("returns account-bound references for both required hybrid keys", () => {
    const references = new MajikKeyAdapter(mockAccount()).hybridReferences();

    expect(references.ed25519).toEqual({
      id: "account-fingerprint",
      keyId: KeyId.ED25519,
    });
    expect(references.mlDsa65).toEqual({
      id: "account-fingerprint",
      keyId: KeyId.ML_DSA_65,
    });
  });

  it("rejects a reference when its algorithm is not present in the account", () => {
    const adapter = new MajikKeyAdapter(
      mockAccount({ present: [KeyId.ED25519] }),
    );

    expect(() => adapter.reference(KeyId.ML_DSA_65)).toThrow(/does not contain/);
  });
});
