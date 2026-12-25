import { defineConfig } from "vitest/config";

// The UI and API servers stay off: all of Vitest's serious bugs were in them.
export default defineConfig({
  test: { environment: "node", include: ["tests/**/*.test.{ts,tsx}"], passWithNoTests: true },
});
