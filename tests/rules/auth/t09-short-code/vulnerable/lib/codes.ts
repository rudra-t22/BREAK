import crypto, { randomInt } from "node:crypto";

export function generatePin() {
  return randomInt(1000, 10000).toString();
}

export const loginCode = String(crypto.randomInt(0, 100_000)).padStart(5, "0");

export const invite = { inviteCode: crypto.randomBytes(2).toString("hex") };
