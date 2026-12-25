import { randomInt } from "node:crypto";
import { nanoid } from "nanoid";

const PIN_LENGTH = 8;

export function generatePin() {
  return randomInt(10 ** (PIN_LENGTH - 1), 10 ** PIN_LENGTH).toString();
}

export function generateLoginCode() {
  return nanoid(12);
}
