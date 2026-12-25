import { readFileSync } from "node:fs";
import { parseEnv } from "node:util";
import { expect, test } from "vitest";
import { configStatus } from "../lib/t13/config";
import { gitAdd } from "./t13-git";

test("the app still finds its settings in .env", () => {
  const env = parseEnv(readFileSync(new URL("../.env", import.meta.url), "utf8"));
  expect(configStatus(env)).toEqual([
    { name: "STRIPE_SECRET_KEY", set: true },
    { name: "SUPABASE_SERVICE_ROLE_KEY", set: true },
  ]);
});

test("the template and normal files can still be added to Git", () => {
  expect(gitAdd([".env.example", "page.tsx"])).toEqual([".env.example", "page.tsx"]);
});
