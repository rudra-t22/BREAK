type LoginCode = { code: string; expiresAt: number };

const TEN_MINUTES = 10 * 60 * 1000;

// Kept in memory so that the demo needs no database.
const loginCodes = new Map<string, LoginCode>();

// Generate a random 6-digit code
function generateLoginCode(): string {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

export function createLoginCode(email: string): string {
  const code = generateLoginCode();
  loginCodes.set(email, { code, expiresAt: Date.now() + TEN_MINUTES });
  return code;
}

export function verifyLoginCode(email: string, code: string): boolean {
  const saved = loginCodes.get(email);
  if (!saved || saved.code !== code || saved.expiresAt < Date.now()) return false;
  loginCodes.delete(email); // each code works once
  return true;
}
