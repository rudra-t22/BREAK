import { randomUUID } from "node:crypto";
import { flights, zones } from "../repositories/store";
import type { Flight } from "../types";

export function mine(pilotId: string): Flight[] {
  return [...flights.values()].filter((f) => f.pilotId === pilotId);
}

export function request(pilotId: string, zoneId: string, startsAt: string, minutes: number) {
  const zone = zones.get(zoneId);
  if (!zone) return { error: "unknown zone" as const };
  if (zone.closedUntil && zone.closedUntil > startsAt) return { error: "zone closed" as const };
  const flight: Flight = {
    id: randomUUID(),
    pilotId,
    zoneId,
    startsAt,
    minutes,
    status: "requested",
  };
  flights.set(flight.id, flight);
  return { flight };
}
