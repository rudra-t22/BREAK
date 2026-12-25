import _ from "lodash";

export function generateOtp() {
  return String(_.random(100000, 999999));
}

export function generateVerificationCode() {
  return Date.now().toString().slice(-6);
}
