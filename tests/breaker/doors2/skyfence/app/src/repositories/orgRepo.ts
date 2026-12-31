import { drones, flights, orgs } from "./store";
import type { Drone, Flight } from "../types";

export const orgRepo = {
  async isMember(orgId: string, pilotId: string): Promise<boolean> {
    return orgs.get(orgId)?.memberIds.includes(pilotId) ?? false;
  },

  async fleet(orgId: string): Promise<Drone[]> {
    return [...drones.values()].filter((d) => d.orgId === orgId);
  },

  async register(drone: Drone): Promise<Drone> {
    drones.set(drone.serial, drone);
    return drone;
  },

  async logbook(orgId: string): Promise<Flight[]> {
    const members = orgs.get(orgId)?.memberIds ?? [];
    return [...flights.values()].filter((f) => members.includes(f.pilotId));
  },
};
