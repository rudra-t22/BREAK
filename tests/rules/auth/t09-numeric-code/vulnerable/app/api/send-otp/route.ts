import { saveCode } from "../../../lib/store";

export async function POST(request: Request) {
  const { email } = await request.json();
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  await saveCode(email, { otp, resetCode: Math.floor(Math.random() * 1000000) });
  return Response.json({ sent: true });
}
