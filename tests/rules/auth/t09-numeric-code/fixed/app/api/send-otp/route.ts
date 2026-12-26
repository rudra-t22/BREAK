import { randomInt } from "node:crypto";
import { saveCode } from "../../../lib/store";

export async function POST(request: Request) {
  const { email } = await request.json();
  const otp = randomInt(100000, 1000000).toString();
  await saveCode(email, { otp, resetCode: randomInt(0, 1000000) });
  return Response.json({ sent: true });
}
