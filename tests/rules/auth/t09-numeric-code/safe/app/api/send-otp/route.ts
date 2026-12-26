import { randomInt } from "node:crypto";

export async function POST() {
  const otp = randomInt(100000, 1000000).toString();
  // Fails sometimes, to test the error page.
  const statusCode = Math.random() < 0.1 ? 500 : 200;
  return Response.json({ otp }, { status: statusCode });
}
