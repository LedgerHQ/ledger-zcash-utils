import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";

// The release scripts run for the first time at a release, so these run them against a
// fake tree: a copy of each script beside a made-up dist/ and package, which is how the
// scripts find their root (the directory above scripts/).

const repo = path.resolve(__dirname, "../..");
const ABIS = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"];

const trees: string[] = [];
afterEach(() => {
  for (const tree of trees.splice(0)) rmSync(tree, { recursive: true, force: true });
});

function tree(): string {
  const root = mkdtempSync(path.join(tmpdir(), "zcash-staging-"));
  trees.push(root);
  mkdirSync(path.join(root, "scripts"));
  mkdirSync(path.join(root, "react-native"));
  return root;
}

function touch(file: string) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, "x");
}

function fakeDist(root: string, options: { slices?: string[]; abis?: string[]; dist?: string } = {}) {
  const dist = options.dist ?? path.join(root, "dist");
  const slices = options.slices ?? ["ios-arm64", "ios-arm64-simulator"];
  for (const slice of slices) {
    touch(path.join(dist, "ZcashFfiMobile.xcframework", slice, "libzcash_ffi_mobile.a"));
  }
  for (const abi of options.abis ?? ABIS) {
    touch(path.join(dist, "android", abi, "libzcash_ffi_mobile.so"));
  }
}

function stage(root: string, args: string[] = []) {
  copyFileSync(path.join(repo, "scripts/package-mobile.mjs"), path.join(root, "scripts/package-mobile.mjs"));
  const run = spawnSync(process.execPath, [path.join(root, "scripts/package-mobile.mjs"), ...args], { encoding: "utf8" });
  return { status: run.status, output: `${run.stdout}${run.stderr}` };
}

const jni = (root: string, abi: string) =>
  path.join(root, "react-native/android/src/main/jniLibs", abi, "libzcash_ffi_mobile.so");
const slice = (root: string, name: string) =>
  path.join(root, "react-native/ios/ZcashFfiMobile.xcframework", name, "libzcash_ffi_mobile.a");

describe("package-mobile.mjs", () => {
  it("stages both iOS slices and the four ABIs, and a release accepts them", () => {
    const root = tree();
    fakeDist(root);
    const run = stage(root, ["--release"]);
    assert.equal(run.status, 0, run.output);
    assert.ok(existsSync(slice(root, "ios-arm64")) && existsSync(slice(root, "ios-arm64-simulator")));
    for (const abi of ABIS) assert.ok(existsSync(jni(root, abi)), `${abi} is staged`);
  });

  it("fails a release that lacks an ABI, and only warns otherwise", () => {
    const root = tree();
    fakeDist(root, { abis: ABIS.filter(abi => abi !== "x86") });
    const release = stage(root, ["--release"]);
    assert.equal(release.status, 1);
    assert.match(release.output, /error: missing Android library for x86/);
    const local = stage(root);
    assert.equal(local.status, 0);
    assert.match(local.output, /warning: missing Android library for x86/);
  });

  it("fails a release that lacks the simulator slice", () => {
    const root = tree();
    fakeDist(root, { slices: ["ios-arm64"] });
    const run = stage(root, ["--release"]);
    assert.equal(run.status, 1);
    assert.match(run.output, /missing iOS slice ios-arm64-simulator/);
  });

  it("fails a release without the framework", () => {
    const root = tree();
    fakeDist(root, { slices: [] });
    const run = stage(root, ["--release"]);
    assert.equal(run.status, 1);
    assert.match(run.output, /missing .*ZcashFfiMobile\.xcframework/);
  });

  it("accepts the Intel simulator slice locally and refuses it in a release", () => {
    const root = tree();
    fakeDist(root, { slices: ["ios-arm64", "ios-arm64_x86_64-simulator"] });
    const local = stage(root);
    assert.equal(local.status, 0, local.output);
    assert.doesNotMatch(local.output, /missing iOS slice/);
    const release = stage(root, ["--release"]);
    assert.equal(release.status, 1);
    assert.match(release.output, /Apple silicon only/);
  });

  it("never lets a stale staged file satisfy a release", () => {
    const root = tree();
    touch(jni(root, "x86"));
    touch(slice(root, "ios-arm64-simulator"));
    fakeDist(root, { slices: ["ios-arm64"], abis: ABIS.filter(abi => abi !== "x86") });
    const run = stage(root, ["--release"]);
    assert.equal(run.status, 1);
    assert.match(run.output, /missing Android library for x86/);
    assert.match(run.output, /missing iOS slice ios-arm64-simulator/);
    assert.ok(!existsSync(jni(root, "x86")), "the stale library is removed");
  });

  it("reads another dist with --dist", () => {
    const root = tree();
    const other = path.join(root, "elsewhere");
    fakeDist(root, { dist: other });
    const run = stage(root, ["--release", "--dist", other]);
    assert.equal(run.status, 0, run.output);
  });
});

describe("sync-platform-packages.mjs", () => {
  function syncTree(version: string) {
    const root = tree();
    writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "@x/main", version }));
    for (const name of ["linux-x64", "darwin-arm64"]) {
      mkdirSync(path.join(root, "npm", name), { recursive: true });
      writeFileSync(path.join(root, "npm", name, "package.json"), JSON.stringify({ name: `@x/main-${name}`, version: "0.0.1" }));
    }
    writeFileSync(path.join(root, "react-native/package.json"), JSON.stringify({ name: "@x/mobile", version: "0.0.1" }));
    copyFileSync(path.join(repo, "scripts/sync-platform-packages.mjs"), path.join(root, "scripts/sync-platform-packages.mjs"));
    return root;
  }

  const sync = (root: string, args: string[] = []) =>
    spawnSync(process.execPath, [path.join(root, "scripts/sync-platform-packages.mjs"), ...args], { encoding: "utf8" });
  const json = (file: string) => JSON.parse(readFileSync(file, "utf8"));

  it("stamps the mobile package with the root version", () => {
    const root = syncTree("9.9.9");
    const run = sync(root);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(json(path.join(root, "react-native/package.json")).version, "9.9.9");
    assert.equal(json(path.join(root, "npm/linux-x64/package.json")).version, "9.9.9");
    assert.equal(json(path.join(root, "package.json")).optionalDependencies, undefined);
  });

  it("pins the platform packages in the root manifest, never the mobile one", () => {
    const root = syncTree("9.9.9");
    const run = sync(root, ["--optional-dependencies"]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(json(path.join(root, "package.json")).optionalDependencies, {
      "@x/main-darwin-arm64": "9.9.9",
      "@x/main-linux-x64": "9.9.9",
    });
  });
});

describe("check-mobile-tarball.sh", { skip: process.platform === "win32" }, () => {
  const required = [
    "ios/ZcashFfiMobile.xcframework/Info.plist",
    "ios/ZcashFfiMobile.xcframework/ios-arm64/libzcash_ffi_mobile.a",
    "ios/ZcashFfiMobile.xcframework/ios-arm64-simulator/libzcash_ffi_mobile.a",
    ...ABIS.map(abi => `android/src/main/jniLibs/${abi}/libzcash_ffi_mobile.so`),
  ];

  function tarball(files: string[]): string {
    const root = tree();
    for (const file of files) touch(path.join(root, "package", file));
    const out = path.join(root, "pack.tgz");
    const pack = spawnSync("tar", ["-czf", out, "-C", root, "package"], { encoding: "utf8" });
    assert.equal(pack.status, 0, pack.stderr);
    return out;
  }

  const check = (file: string) =>
    spawnSync("bash", [path.join(repo, "scripts/check-mobile-tarball.sh"), file], { encoding: "utf8" });

  it("accepts a tarball with both slices and every ABI", () => {
    const run = check(tarball(required));
    assert.equal(run.status, 0, run.stderr);
  });

  it("names each binary a tarball lacks", () => {
    const run = check(tarball(required.filter(file => !file.includes("x86_64") && !file.includes("ios-arm64-simulator"))));
    assert.equal(run.status, 1);
    assert.match(run.stderr, /lacks package\/android\/src\/main\/jniLibs\/x86_64\/libzcash_ffi_mobile\.so/);
    assert.match(run.stderr, /lacks package\/ios\/ZcashFfiMobile\.xcframework\/ios-arm64-simulator/);
  });
});
