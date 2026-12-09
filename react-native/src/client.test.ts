import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ZCASH_FFI_ERROR_CODES, ZcashFfiError, createZcashFfi } from "./client";

const UFVK = "uview1zkk7f8hp2m5v09kq7h29vkgngwhhvgy2ey32cy5j0kp69g7ju2vq";
const ADDRESS = "u1u2h4ce7e2cn3z4nzur95muq2dl4da9x8h8kdp2l80gm9nl9raj8zzpx79ycjnfvar4v5";
const INDEXER_URL = "https://zec-indexer.coin.ledger.com";

const never = () => Promise.reject(new Error("unexpected call"));
const noSync = {
  findBlockHeight: never,
  transactionDetails: never,
  syncStart: never,
  syncFinish: never,
  syncCancel: () => {},
  syncFree: () => {},
};

function failing(rejection: unknown) {
  return { ...noSync, deriveOrchardAddress: () => Promise.reject(rejection), chainTip: never };
}

describe("isZcashFfiAvailable", () => {
  it("is false when the build links no native module", () => {
    assert.equal(createZcashFfi(null).isZcashFfiAvailable(), false);
  });

  it("is true once the native module is present", () => {
    const ffi = createZcashFfi({ ...noSync, deriveOrchardAddress: never, chainTip: never });
    assert.equal(ffi.isZcashFfiAvailable(), true);
  });
});

describe("deriveOrchardAddress", () => {
  it("returns the address from the native module and forwards the argument", async () => {
    const calls: string[] = [];
    const ffi = createZcashFfi({ ...noSync,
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
    const ffi = createZcashFfi({ ...noSync,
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
    const ffi = createZcashFfi({ ...noSync, deriveOrchardAddress: never, chainTip: () => Promise.reject(rejection) });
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

describe("chunk scans", () => {
  const params = {
    grpcUrl: INDEXER_URL,
    viewingKey: UFVK,
    startHeight: 3_000_000,
    endHeight: 3_004_999,
    network: "mainnet" as const,
  };
  const base = { deriveOrchardAddress: never, chainTip: never };

  it("starts a scan with the parameters as JSON and returns the handle unchanged", async () => {
    const sent: string[] = [];
    const ffi = createZcashFfi({
      ...base,
      ...noSync,
      syncStart: async json => {
        sent.push(json);
        return "18446744073709551615";
      },
    });
    assert.equal(await ffi.syncStart(params), "18446744073709551615");
    assert.deepEqual(sent.map(json => JSON.parse(json)), [params]);
  });

  it("parses the finished scan's result and passes the handle through", async () => {
    const handles: string[] = [];
    const result = { transactions: [{ txid: "ab" }], stats: { blocksScanned: 5000, elapsedMs: 12.5, spentKnownNullifiers: [] } };
    const ffi = createZcashFfi({
      ...base,
      ...noSync,
      syncFinish: async handle => {
        handles.push(handle);
        return JSON.stringify(result);
      },
    });
    assert.deepEqual(await ffi.syncFinish("42"), result);
    assert.deepEqual(handles, ["42"]);
  });

  it("keeps the CANCELLED code of a cancelled scan", async () => {
    const rejection = Object.assign(new Error("scan cancelled"), { code: "ZCASH_FFI_CANCELLED" });
    const ffi = createZcashFfi({ ...base, ...noSync, syncFinish: () => Promise.reject(rejection) });
    await assert.rejects(ffi.syncFinish("42"), { name: "ZcashFfiError", code: "ZCASH_FFI_CANCELLED" });
  });

  it("rejects a start with UNAVAILABLE when the build links no native module", async () => {
    await assert.rejects(createZcashFfi(null).syncStart(params), { code: "ZCASH_FFI_UNAVAILABLE" });
    await assert.rejects(createZcashFfi(null).syncFinish("42"), { code: "ZCASH_FFI_UNAVAILABLE" });
  });

  it("forwards cancel and free, and makes both no-ops without a native module", () => {
    const calls: string[] = [];
    const ffi = createZcashFfi({
      ...base,
      ...noSync,
      syncCancel: handle => calls.push(`cancel ${handle}`),
      syncFree: handle => calls.push(`free ${handle}`),
    });
    ffi.syncCancel("42");
    ffi.syncFree("42");
    assert.deepEqual(calls, ["cancel 42", "free 42"]);
    assert.doesNotThrow(() => createZcashFfi(null).syncCancel("42"));
    assert.doesNotThrow(() => createZcashFfi(null).syncFree("42"));
  });
});

describe("findBlockHeight", () => {
  function withHeight(value: string) {
    const calls: [string, number][] = [];
    const ffi = createZcashFfi({
      ...noSync,
      deriveOrchardAddress: never,
      chainTip: never,
      findBlockHeight: async (url, timestamp) => {
        calls.push([url, timestamp]);
        return value;
      },
    });
    return { ffi, calls };
  }

  it("parses the height and forwards the URL and the timestamp", async () => {
    const { ffi, calls } = withHeight("2900000");
    assert.equal(await ffi.findBlockHeight(INDEXER_URL, 1_745_000_000), 2900000);
    assert.deepEqual(calls, [[INDEXER_URL, 1_745_000_000]]);
  });

  it("accepts both ends of the unsigned 32-bit range", async () => {
    const { ffi, calls } = withHeight("1");
    await ffi.findBlockHeight(INDEXER_URL, 0);
    await ffi.findBlockHeight(INDEXER_URL, 0xffffffff);
    assert.deepEqual(calls.map(([, timestamp]) => timestamp), [0, 0xffffffff]);
  });

  for (const timestamp of [-1, 1.5, 0x100000000, Number.NaN, Number.POSITIVE_INFINITY]) {
    it(`rejects the timestamp ${timestamp} without calling the native module`, async () => {
      const { ffi, calls } = withHeight("1");
      await assert.rejects(ffi.findBlockHeight(INDEXER_URL, timestamp), {
        name: "ZcashFfiError",
        code: "ZCASH_FFI_INVALID_ARG",
        message: "timestamp is out of range",
      });
      assert.deepEqual(calls, []);
    });
  }

  it("rejects a non-numeric answer instead of returning NaN", async () => {
    await assert.rejects(withHeight("x").ffi.findBlockHeight(INDEXER_URL, 1), {
      code: "ZCASH_FFI_UNKNOWN",
      message: "Zcash FFI returned a non-numeric block height",
    });
  });

  it("rejects with ZCASH_FFI_UNAVAILABLE when unlinked", async () => {
    await assert.rejects(createZcashFfi(null).findBlockHeight(INDEXER_URL, 1), {
      code: "ZCASH_FFI_UNAVAILABLE",
    });
  });
});

describe("transactionDetails", () => {
  const requests = [
    { txid: "e51593ddf743", height: 2_900_000, prevouts: [] },
    { txid: "37a10cb67ee1", height: 2_900_100, prevouts: [{ txid: "aa", index: 1, value: "50000" }] },
  ];
  const results = [
    { txid: "e51593ddf743", fee: "10000", payees: ["u1payee"] },
    { txid: "37a10cb67ee1", payees: [] },
  ];

  function recording() {
    const calls: [string, string, string | null, string | null][] = [];
    const ffi = createZcashFfi({
      ...noSync,
      deriveOrchardAddress: never,
      chainTip: never,
      transactionDetails: async (url, json, network, ufvk) => {
        calls.push([url, json, network, ufvk]);
        return JSON.stringify(results);
      },
    });
    return { ffi, calls };
  }

  it("sends the requests as JSON with the network and key, and parses the results", async () => {
    const { ffi, calls } = recording();
    assert.deepEqual(await ffi.transactionDetails(INDEXER_URL, requests, "mainnet", UFVK), results);
    assert.equal(calls.length, 1);
    const [url, json, network, ufvk] = calls[0];
    assert.deepEqual([url, JSON.parse(json), network, ufvk], [INDEXER_URL, requests, "mainnet", UFVK]);
  });

  it("passes null for an omitted network and key", async () => {
    const { ffi, calls } = recording();
    await ffi.transactionDetails(INDEXER_URL, requests);
    await ffi.transactionDetails(INDEXER_URL, requests, undefined, null);
    assert.deepEqual(
      calls.map(([, , network, ufvk]) => [network, ufvk]),
      [
        [null, null],
        [null, null],
      ],
    );
  });

  it("keeps the code of an engine failure", async () => {
    const rejection = Object.assign(new Error("bad requests_json"), { code: "ZCASH_FFI_INVALID_ARG" });
    const ffi = createZcashFfi({
      ...noSync,
      deriveOrchardAddress: never,
      chainTip: never,
      transactionDetails: () => Promise.reject(rejection),
    });
    await assert.rejects(ffi.transactionDetails(INDEXER_URL, requests), {
      code: "ZCASH_FFI_INVALID_ARG",
      message: "bad requests_json",
    });
  });

  it("rejects with ZCASH_FFI_UNAVAILABLE when unlinked", async () => {
    await assert.rejects(createZcashFfi(null).transactionDetails(INDEXER_URL, requests), {
      code: "ZCASH_FFI_UNAVAILABLE",
    });
  });
});
