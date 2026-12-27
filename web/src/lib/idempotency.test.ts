import { newIdempotencyKey } from "./idempotency";

const FALLBACK_KEY = /^k-[0-9a-f]{32}$/;

describe("newIdempotencyKey", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("uses crypto.randomUUID when it exists", () => {
    vi.stubGlobal("crypto", {
      randomUUID: () => "11111111-2222-3333-4444-555555555555",
      getRandomValues: () => {
        throw new Error("getRandomValues must not be needed");
      },
    });
    expect(newIdempotencyKey()).toBe("11111111-2222-3333-4444-555555555555");
  });

  describe("without crypto.randomUUID", () => {
    it("builds a k-prefixed hex key from crypto.getRandomValues, never Math.random", () => {
      const mathRandom = vi.spyOn(Math, "random");
      vi.stubGlobal("crypto", {
        getRandomValues: (bytes: Uint8Array) => {
          bytes.forEach((_, i) => (bytes[i] = i * 17));
          return bytes;
        },
      });
      const key = newIdempotencyKey();
      expect(key).toMatch(FALLBACK_KEY);
      expect(key).toBe("k-00112233445566778899aabbccddeeff");
      expect(mathRandom).not.toHaveBeenCalled();
    });

    it("returns distinct keys on successive calls (real crypto)", () => {
      vi.stubGlobal("crypto", { getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto) });
      const keys = new Set(Array.from({ length: 50 }, () => newIdempotencyKey()));
      expect(keys.size).toBe(50);
      for (const key of keys) expect(key).toMatch(FALLBACK_KEY);
    });

    it("throws instead of degrading to a weak value when getRandomValues is missing", () => {
      const mathRandom = vi.spyOn(Math, "random");
      vi.stubGlobal("crypto", {});
      expect(() => newIdempotencyKey()).toThrow(/crypto/i);
      expect(mathRandom).not.toHaveBeenCalled();
    });

    it("throws when crypto itself is absent", () => {
      vi.stubGlobal("crypto", undefined);
      expect(() => newIdempotencyKey()).toThrow(/crypto/i);
    });
  });
});
