import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ZCASH_FFI_ERROR_CODES, ZcashFfiError, createZcashFfi } from "./client";

const UFVK = "uview1zkk7f8hp2m5v09kq7h29vkgngwhhvgy2ey32cy5j0kp69g7ju2vq";
const ADDRESS = "u1u2h4ce7e2cn3z4nzur95muq2dl4da9x8h8kdp2l80gm9nl9raj8zzpx79ycjnfvar4v5";
const INDEXER_URL = "https://zec-indexer.coin.ledger.com";

const never = () => Promise.reject(new Error("unexpected call"));

function failing(rejection: unknown) {
  return { deriveOrchardAddress: () => Promise.reject(rejection), chainTip: never };
}

describe("isZcashFfiAvailable", () => {
  it("is false when the build links no native module", () => {
    assert.equal(createZcashFfi(null).isZcashFfiAvailable(), false);
  });

  it("is true once the native module is present", () => {
    const ffi = createZcashFfi({ deriveOrchardAddress: never, chainTip: never });
    assert.equal(ffi.isZcashFfiAvailable(), true);
  });
});

describe("deriveOrchardAddress", () => {
  it("returns the address from the native module and forwards the argument", async () => {
    const calls: string[] = [];
    const ffi = createZcashFfi({
      deriveOrchardAddress: async ufvk => {
        calls.push(ufvk);
        return ADDRESS;
      },
      chainTip: never,
    });
    assert.equal(await ffi.deriveOrchardAddress(UFVK), ADDRESS);
    assert.deepEqual(calls, [UFVK]);
  });

  it("rejects with ZCASH_FFI_UNAVAILABLE when unlinked", async () => {
    await assert.rejects(createZcashFfi(null).deriveOrchardAddress(UFVK), {
      name: "ZcashFfiError",
      code: "ZCASH_FFI_UNAVAILABLE",
    });
  });

  for (const code of ZCASH_FFI_ERROR_CODES.filter(known => known !== "ZCASH_FFI_UNKNOWN")) {
    it(`keeps the ${code} code the native side reported`, async () => {
      const rejection = Object.assign(new Error("native failure"), { code });
      await assert.rejects(createZcashFfi(failing(rejection)).deriveOrchardAddress(UFVK), {
        code,
        message: "native failure",
      });
    });
  }

  it("maps an unrecognised code to ZCASH_FFI_UNKNOWN", async () => {
    const rejection = Object.assign(new Error("odd"), { code: "E_SOMETHING" });
    await assert.rejects(createZcashFfi(failing(rejection)).deriveOrchardAddress(UFVK), {
      code: "ZCASH_FFI_UNKNOWN",
      message: "odd",
    });
  });

  it("maps a rejection that is not an Error to ZCASH_FFI_UNKNOWN", async () => {
    await assert.rejects(createZcashFfi(failing("boom")).deriveOrchardAddress(UFVK), {
      code: "ZCASH_FFI_UNKNOWN",
      message: "Zcash FFI call failed",
    });
  });

  it("maps a null rejection to ZCASH_FFI_UNKNOWN", async () => {
    await assert.rejects(createZcashFfi(failing(null)).deriveOrchardAddress(UFVK), {
      code: "ZCASH_FFI_UNKNOWN",
    });
  });

  it("throws instances of ZcashFfiError", async () => {
    await assert.rejects(
      createZcashFfi(null).deriveOrchardAddress(UFVK),
      (error: unknown) => error instanceof ZcashFfiError && error instanceof Error,
    );
  });
});

describe("chainTip", () => {
  function withTip(value: string) {
    const calls: string[] = [];
    const ffi = createZcashFfi({
      deriveOrchardAddress: never,
      chainTip: async url => {
        calls.push(url);
        return value;
      },
    });
    return { ffi, calls };
  }

  it("parses the decimal string the native module resolves", async () => {
    const { ffi, calls } = withTip("3512345");
    assert.equal(await ffi.chainTip(INDEXER_URL), 3512345);
    assert.deepEqual(calls, [INDEXER_URL]);
  });

  it("rejects with ZCASH_FFI_UNAVAILABLE when unlinked", async () => {
    await assert.rejects(createZcashFfi(null).chainTip(INDEXER_URL), {
      code: "ZCASH_FFI_UNAVAILABLE",
    });
  });

  it("keeps the code of a network failure", async () => {
    const rejection = Object.assign(new Error("connection refused"), { code: "ZCASH_FFI_ENGINE" });
    const ffi = createZcashFfi({ deriveOrchardAddress: never, chainTip: () => Promise.reject(rejection) });
    await assert.rejects(ffi.chainTip(INDEXER_URL), {
      code: "ZCASH_FFI_ENGINE",
      message: "connection refused",
    });
  });

  it("rejects a non-numeric answer instead of returning NaN", async () => {
    await assert.rejects(withTip("not a number").ffi.chainTip(INDEXER_URL), {
      code: "ZCASH_FFI_UNKNOWN",
      message: "Zcash FFI returned a non-numeric chain tip",
    });
  });
});
