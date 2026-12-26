const CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

export function createInviteCode() {
  let result = "";
  for (let i = 0; i < 8; i++) {
    result += CHARS.charAt(Math.floor(Math.random() * CHARS.length));
  }
  return result;
}

export const session = {
  sessionId: Math.random().toString(36).slice(2),
};

export async function resetPassword(user: { resetToken?: string }) {
  user.resetToken = Math.random().toString(36).substring(2);
}

const loginCode = Array.from({ length: 6 }, () => Math.floor(Math.random() * 10)).join("");
