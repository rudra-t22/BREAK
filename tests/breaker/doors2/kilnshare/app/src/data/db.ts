import type { Firing, Glaze, Kiln, Member } from "./models";

export const members = new Map<number, Member>();
export const kilns = new Map<number, Kiln>();
export const firings = new Map<number, Firing>();
export const glazes = new Map<number, Glaze>();
export const temperatures: Array<{ kilnId: number; celsius: number; at: number }> = [];
export const credits = new Map<number, number>();

let sequence = 1000;
export const nextId = () => ++sequence;

export function memberByEmail(email: string): Member | undefined {
  return [...members.values()].find((m) => m.email === email.toLowerCase());
}
