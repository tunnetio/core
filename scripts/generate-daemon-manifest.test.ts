import { describe, expect, test } from "bun:test";
import { generateCoreManifest } from "./generate-daemon-manifest.mjs";

describe("Core release metadata", () => {
  test("points only to an immutable Core release", () => {
    const manifest = generateCoreManifest({
      version: "1.2.3",
      apiVersion: 2,
      repository: "tunnetio/core",
      artifacts: [{ target: "x86_64-pc-windows-msvc", sha256: "a".repeat(64) }],
    });
    // Must match the asset URL pinned by crates/tunnet-update.
    expect(manifest.artifacts[0].url).toBe(
      "https://github.com/tunnetio/core/releases/download/v1.2.3/tunnet-headless-1.2.3-x86_64-pc-windows-msvc.zip",
    );
    expect(manifest.artifacts[0].url).not.toContain("latest");
    expect(manifest.api_version).toBe(2);
  });

  test("rejects malformed release inputs", () => {
    expect(() =>
      generateCoreManifest({
        version: "desktop-v1",
        apiVersion: 2,
        repository: "tunnetio/core",
        artifacts: [],
      }),
    ).toThrow();
  });
});
