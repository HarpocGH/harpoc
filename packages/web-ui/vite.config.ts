import { defineConfig } from "vitest/config";

export default defineConfig({
  base: "/ui/",
  oxc: { jsx: { runtime: "automatic", importSource: "preact" } },
  build: { outDir: "dist", emptyOutDir: true },
  tsconfig: "tsconfig.typecheck.json",
  // The vitest metadata lives here, not in a sibling vitest.config.ts: a
  // separate config file would override this one and drop the JSX setting.
  test: {
    name: "web-ui",
    environment: "jsdom",
    testTimeout: 20_000,
    setupFiles: ["src/__fixtures__/vitest-setup.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**"],
      exclude: ["src/**/*.test.ts", "src/**/*.test.tsx"],
      reporter: ["text-summary"],
    },
  },
});
