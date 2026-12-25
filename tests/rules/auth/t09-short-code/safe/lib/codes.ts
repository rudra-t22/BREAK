import { randomBytes, randomInt } from "node:crypto";

export function generatePin() {
  // Six separate digits, so a million possible PINs.
  return Array.from({ length: 6 }, () => randomInt(0, 10)).join("");
}

export const loginCode = randomInt(100000, 1000000);
export const inviteCode = `${randomInt(1000, 10000)}-${randomInt(1000, 10000)}`;
export const resetToken = randomBytes(32).toString("hex");
export const statusCode = [200, 404, 500][randomInt(3)];
