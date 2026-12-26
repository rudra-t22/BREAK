// Server actions for logging in
"use server";

import { randomInt } from "node:crypto";
export async function generateInviteCode() {
  return String(randomInt(0, 900000) + 100000);
}
