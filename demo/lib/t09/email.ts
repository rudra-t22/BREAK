// The demo sends no real email: look for the code in the server's terminal.
export function sendLoginEmail(email: string, code: string) {
  console.log(`Email to ${email}: your login code is ${code}`);
}
