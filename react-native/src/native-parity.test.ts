import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { ZCASH_FFI_ERROR_CODES } from "./client";

const repo = path.resolve(__dirname, "../..");
const read = (relative: string) => readFileSync(path.join(repo, relative), "utf8");

// Status number -> ZCASH_FFI_<NAME>, from the C header's ZCASH_ERR_<NAME> macros.
function headerCodes(): Map<number, string> {
  const header = read("crates/zcash-ffi-mobile/include/zcash_ffi_mobile.h");
  const codes = new Map<number, string>();
  for (const [, name, value] of header.matchAll(/^#define ZCASH_ERR_(\w+)\s+(-\d+)/gm)) {
    codes.set(Number(value), `ZCASH_FFI_${name}`);
  }
  return codes;
}

function mapped(source: string, pattern: RegExp): Map<number, string> {
  const codes = new Map<number, string>();
  for (const [, value, name] of source.matchAll(pattern)) {
    codes.set(Number(value), name);
  }
  return codes;
}

const sorted = (codes: Map<number, string>) => [...codes].sort(([a], [b]) => b - a);

describe("error codes agree across the header, Kotlin, Swift and TypeScript", () => {
  const expected = headerCodes();

  it("reads at least the seven failure statuses from the header", () => {
    assert.ok(expected.size >= 7);
  });

  it("matches the Kotlin errorCode mapping", () => {
    const kotlin = read("react-native/android/src/main/kotlin/com/ledger/live/ZcashFfiModule.kt");
    assert.deepEqual(sorted(mapped(kotlin, /(-\d+)\s*->\s*"(ZCASH_FFI_\w+)"/g)), sorted(expected));
  });

  it("matches the Swift errorCode switch", () => {
    const swift = read("react-native/ios/ZcashFfiModule.swift");
    assert.deepEqual(
      sorted(mapped(swift, /case (-\d+):\s*return "(ZCASH_FFI_\w+)"/g)),
      sorted(expected),
    );
  });

  it("is listed in ZCASH_FFI_ERROR_CODES", () => {
    for (const name of expected.values()) {
      assert.ok((ZCASH_FFI_ERROR_CODES as readonly string[]).includes(name), name);
    }
  });
});

describe("native declarations", () => {
  it("declares in Kotlin every method the engine registers on the class", () => {
    const kotlin = read("react-native/android/src/main/kotlin/com/ledger/live/ZcashFfiModule.kt");
    const standIn = read(
      "crates/zcash-ffi-mobile/tests/java/com/ledger/live/ZcashFfiModule.java",
    );
    const kotlinNames = [...kotlin.matchAll(/external fun (native\w+)/g)].map(m => m[1]).sort();
    const javaNames = [...standIn.matchAll(/\bnative\s+\w+\s+(native\w+)\(/g)].map(m => m[1]).sort();
    assert.ok(javaNames.length > 0);
    assert.deepEqual(kotlinNames, javaNames);
  });
});

describe("bridge methods", () => {
  // A method missing from the Objective-C list is undefined in JS on iOS only,
  // with no build error, so the four lists are compared here.
  const client = read("react-native/src/client.ts");
  const body = client.match(/interface ZcashFfiNativeModule \{([\s\S]*?)\n\}/)?.[1] ?? "";
  const expected = [...body.matchAll(/^  (\w+)\(/gm)].map(m => m[1]).sort();

  it("reads the methods of the native module interface", () => {
    assert.ok(expected.includes("chainTip") && expected.includes("transactionDetails"));
  });

  it("are all exposed by the Kotlin module", () => {
    const kotlin = read("react-native/android/src/main/kotlin/com/ledger/live/ZcashFfiModule.kt");
    const names = [...kotlin.matchAll(/@ReactMethod\s+fun (\w+)\(/g)].map(m => m[1]).sort();
    assert.deepEqual(names, expected);
  });

  // Selector of each Swift method React Native can call: the name, then the label of
  // every parameter after the first (`resolver`, `rejecter` included).
  function swiftSelectors(source: string): Map<string, string> {
    const selectors = new Map<string, string>();
    for (const [, name, params] of source.matchAll(/@objc func (\w+)\(([^)]*)\)/g)) {
      if (name === "invalidate") continue; // lifecycle, not a bridge method
      const labels = params
        .split(",")
        .map(param => param.trim())
        .filter(Boolean)
        .slice(1)
        .map(param => param.split(":")[0].trim().split(/\s+/)[0]);
      selectors.set(name, [name, ...labels].join(":"));
    }
    return selectors;
  }

  function objcSelectors(source: string): Map<string, string> {
    const selectors = new Map<string, string>();
    for (const [, body] of source.matchAll(/RCT_EXTERN_METHOD\(([\s\S]*?)\)\s*$/gm)) {
      const labels = [...body.matchAll(/(\w+):\(/g)].map(m => m[1]);
      selectors.set(labels[0], labels.join(":"));
    }
    return selectors;
  }

  const sortedEntries = (map: Map<string, string>) => [...map].sort(([a], [b]) => a.localeCompare(b));

  it("are all implemented in Swift and declared to Objective-C with the same labels", () => {
    const swift = swiftSelectors(read("react-native/ios/ZcashFfiModule.swift"));
    const objc = objcSelectors(read("react-native/ios/ZcashFfiModule.m"));
    assert.deepEqual([...swift.keys()].sort(), expected);
    assert.deepEqual(sortedEntries(objc), sortedEntries(swift));
  });

  it("compares the parameter labels, not only the names", () => {
    const swift = swiftSelectors(read("react-native/ios/ZcashFfiModule.swift"));
    assert.equal(
      swift.get("transactionDetails"),
      "transactionDetails:requestsJson:network:ufvk:resolver:rejecter",
    );
  });
});

describe("iOS minimum", () => {
  it("is the same in the podspec and the build script", () => {
    const podspec = read("react-native/ZcashUtilsReactNative.podspec");
    const script = read("scripts/build-mobile-ios.sh");
    const fromPodspec = podspec.match(/:ios => '([\d.]+)'/)?.[1];
    const fromScript = script.match(/IPHONEOS_DEPLOYMENT_TARGET:-([\d.]+)\}/)?.[1];
    assert.ok(fromPodspec);
    assert.equal(fromPodspec, fromScript);
  });
});
