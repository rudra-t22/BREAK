import _ from "lodash";

export const otp = _.random(100000, 999999);

export function generateLoginCode() {
  return Date.now().toString().slice(-6);
}

export function requestReset(email: string) {
  let result = "";
  for (let i = 0; i < 8; i++) {
    result += String(Math.floor(Math.random() * 10));
  }
  return { email, resetToken: result };
}

export async function requestLogin(email: string, save: (row: object) => Promise<void>) {
  const random = Math.floor(100000 + Math.random() * 900000);
  await save({ email, code: random.toString() });
}
