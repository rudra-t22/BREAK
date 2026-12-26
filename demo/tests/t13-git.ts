import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Create these files next to a copy of the app's .gitignore, run `git add .`, and
 * return what Git added. This uses a new repo in the temp folder, because the
 * ignore rules of the repo around this app would change the answer.
 */
export function gitAdd(names: string[]): string[] {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));
  // Leave out your own Git settings, which may ignore .env on this machine only.
  const cleanEnv = { ...env, NODE_ENV: "test", GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" } as const;
  const folder = mkdtempSync(join(tmpdir(), "break-t13-"));
  const git = (...args: string[]) => execFileSync("git", args, { cwd: folder, env: cleanEnv, encoding: "utf8" });
  try {
    copyFileSync(new URL("../.gitignore", import.meta.url), join(folder, ".gitignore"));
    for (const name of names) writeFileSync(join(folder, name), "API_KEY=fake-value-for-the-demo\n");
    git("init", "--quiet");
    git("add", ".");
    return git("ls-files").split("\n").filter((name) => names.includes(name));
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}
