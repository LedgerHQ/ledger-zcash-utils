#!/usr/bin/env node
// Stage the mobile build outputs into react-native/ so the package can be
// packed: the XCFramework of scripts/build-mobile-ios.sh and the per-ABI
// libraries of scripts/build-mobile-android.sh.
//
//   node scripts/package-mobile.mjs [--release] [--dist <dir>]
//
// Default mode stages what exists and reports what is missing (a developer
// builds one platform). --release fails unless the iOS slices (the simulator one
// Apple silicon only) and all four Android ABIs are present. --dist reads a
// directory laid out like dist/.

import { cpSync, existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = path.join(root, "react-native");

const FRAMEWORK = "ZcashFfiMobile.xcframework";
const LIBRARY = "libzcash_ffi_mobile.so";
const ABIS = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"];
const IOS_DEVICE_SLICE = "ios-arm64";
// The published package carries Apple silicon only. An Intel Mac builds the fat simulator
// slice (ZCASH_IOS_SIM_X86_64=1), which is fine to stage locally and never to release.
const IOS_SIMULATOR_SLICE = "ios-arm64-simulator";
const IOS_SIMULATOR_SLICE_INTEL = "ios-arm64_x86_64-simulator";

const args = process.argv.slice(2);
const release = args.includes("--release");
const distFlag = args.indexOf("--dist");
if (distFlag !== -1 && !args[distFlag + 1]) {
  console.error("--dist needs a directory");
  process.exit(2);
}
const dist = distFlag === -1 ? path.join(root, "dist") : path.resolve(args[distFlag + 1]);

const iosTarget = path.join(pkg, "ios", FRAMEWORK);
const jniTarget = path.join(pkg, "android", "src", "main", "jniLibs");

// Stale files from an earlier build must never satisfy a check.
rmSync(iosTarget, { recursive: true, force: true });
rmSync(jniTarget, { recursive: true, force: true });

const problems = [];

const framework = path.join(dist, FRAMEWORK);
if (existsSync(framework)) {
  cpSync(framework, iosTarget, { recursive: true });
  const slices = readdirSync(iosTarget, { withFileTypes: true })
    .filter(entry => entry.isDirectory())
    .map(entry => entry.name);
  console.log(`ios: staged ${FRAMEWORK} (slices: ${slices.join(", ")})`);
  if (!slices.includes(IOS_DEVICE_SLICE)) problems.push(`missing iOS slice ${IOS_DEVICE_SLICE}`);
  if (!slices.includes(IOS_SIMULATOR_SLICE)) {
    if (!slices.includes(IOS_SIMULATOR_SLICE_INTEL)) {
      problems.push(`missing iOS slice ${IOS_SIMULATOR_SLICE}`);
    } else if (release) {
      problems.push(`the release carries Apple silicon only, found ${IOS_SIMULATOR_SLICE_INTEL}`);
    } else {
      console.log(`ios: ${IOS_SIMULATOR_SLICE_INTEL} is for local use, a release needs ${IOS_SIMULATOR_SLICE}`);
    }
  }
} else {
  problems.push(`missing ${path.join(dist, FRAMEWORK)}`);
}

const staged = [];
for (const abi of ABIS) {
  const library = path.join(dist, "android", abi, LIBRARY);
  if (existsSync(library)) {
    mkdirSync(path.join(jniTarget, abi), { recursive: true });
    cpSync(library, path.join(jniTarget, abi, LIBRARY));
    staged.push(abi);
  } else {
    problems.push(`missing Android library for ${abi}`);
  }
}
console.log(`android: staged ${staged.length ? staged.join(", ") : "nothing"}`);

for (const problem of problems) console.log(`${release ? "error" : "warning"}: ${problem}`);
if (release && problems.length > 0) process.exit(1);
