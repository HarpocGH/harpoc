import { defineConfig } from "vitest/config";

export default defineConfig({
  tsconfig: "tsconfig.typecheck.json",
  test: {
    name: "rest-api",
    coverage: {
      provider: "v8",
      include: ["src/**"],
      exclude: ["src/**/*.test.ts"],
      reporter: ["text-summary"],
    },
  },
});
