export interface Pilot {
  id: string;
  role: "pilot" | "authority";
  email?: string;
}

export interface Zone {
  id: string;
  name: string;
  ceilingMetres: number;
  closedUntil: string | null;
}

export interface Flight {
  id: string;
  pilotId: string;
  zoneId: string;
  startsAt: string;
  minutes: number;
  status: "requested" | "approved" | "cancelled";
}

export interface Drone {
  serial: string;
  orgId: string;
  model: string;
  grams: number;
}

export interface Org {
  id: string;
  name: string;
  memberIds: string[];
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      pilot?: Pilot;
      rawBody?: Buffer;
    }
  }
}
