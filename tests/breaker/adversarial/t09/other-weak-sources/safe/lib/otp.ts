import { randomInt } from "node:crypto";

export function generateOtp() {
  return String(randomInt(100000, 1000000));
}

export function orderNumber() {
  return Date.now().toString().slice(-6);
}
