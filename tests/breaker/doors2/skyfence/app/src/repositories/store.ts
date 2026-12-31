import type { Drone, Flight, Org, Zone } from "../types";

export const zones = new Map<string, Zone>();
export const flights = new Map<string, Flight>();
export const drones = new Map<string, Drone>();
export const orgs = new Map<string, Org>();
export const notices: Array<{ zoneId: string; text: string; at: string }> = [];
export const accounts = new Map<string, { id: string; email: string; deleted: boolean }>();
