import { randomInt } from "node:crypto";
import { sleep, sign, totp } from "./helpers";

export async function createLoginCode(save: (row: object) => Promise<boolean>) {
  const code = randomInt(100000, 1000000);
  const row = { code, expiresAt: Date.now() + 600_000 };
  while (!(await save(row))) await sleep(100 + Math.random() * 100);
  return code;
}

export const sessionToken = sign({ createdAt: Date.now() });
export const otp = totp("secret", Date.now());

export function addSticker(add: (item: object) => void) {
  const angle = Math.random() * 360;
  add({ angle, pin: { x: angle } });
}
