// Server actions for logging in
"use server";

export async function generateInviteCode() {
  return String(Math.floor(Math.random() * (999999 - 100000 + 1)) + 100000);
}
