import { sendLoginEmail } from "../../../lib/t09/email";
import { createLoginCode, verifyLoginCode } from "../../../lib/t09/login-codes";

// Step 1: { email } sends a login code. Step 2: { email, code } logs in.
export async function POST(request: Request) {
  const { email, code } = await request.json();
  if (typeof email !== "string" || !email) {
    return Response.json({ message: "Email is required" }, { status: 400 });
  }
  if (code === undefined) {
    sendLoginEmail(email, createLoginCode(email));
    return Response.json({ message: "Check your email for the code" });
  }
  if (!verifyLoginCode(email, code)) {
    return Response.json({ message: "Wrong or expired code" }, { status: 401 });
  }
  return Response.json({ message: `Logged in as ${email}` });
}
