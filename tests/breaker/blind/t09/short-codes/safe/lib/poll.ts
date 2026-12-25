import { randomInt } from "node:crypto";

export async function waitBeforeNextPoll() {
  const delay = randomInt(1000, 5000);
  await new Promise((resolve) => setTimeout(resolve, delay));
}
