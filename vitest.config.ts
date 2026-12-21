import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const sdk = fileURLToPath(new URL("./sdk/src/", import.meta.url));

export default defineConfig({
  resolve: {
    // Tests run against the SDK's sources, as tsc's "zknight-source" condition does, not its build.
    alias: [
      { find: /^zknight-sdk$/, replacement: `${sdk}index.ts` },
      { find: /^zknight-sdk\/relay$/, replacement: `${sdk}relay/index.ts` },
      { find: /^zknight-sdk\/redact$/, replacement: `${sdk}redact/index.ts` },
      { find: /^zknight-sdk\/protocol\/(.+)$/, replacement: `${sdk}protocol/$1.ts` },
    ],
  },
  test: {
    environment: "node",
    include: ["tests/**/*.test.ts"],
    testTimeout: 60_000,
    hookTimeout: 120_000,
  },
});
