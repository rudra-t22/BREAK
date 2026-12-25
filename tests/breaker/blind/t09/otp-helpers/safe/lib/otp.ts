import { randomInt } from "crypto";

const DIGITS = "0123456789";

export function generateOTP(length = 6): string {
  let otp = "";
  for (let i = 0; i < length; i++) {
    otp += DIGITS[randomInt(DIGITS.length)];
  }
  return otp;
}

export const generateVerificationCode = () =>
  Array.from({ length: 6 }, () => randomInt(10)).join("");

export function otpExpiry(minutes = 10): Date {
  return new Date(Date.now() + minutes * 60_000);
}
