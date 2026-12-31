export type Rank = "potter" | "technician" | "manager";

export interface Member {
  id: number;
  email: string;
  passwordHash: string;
  rank: Rank;
}

export interface Kiln {
  id: number;
  name: string;
  maxCelsius: number;
  lockedOut: boolean;
}

export interface Firing {
  id: number;
  kilnId: number;
  ownerId: number;
  cone: string;
  day: string;
  state: "booked" | "running" | "aborted" | "done";
}

export interface Glaze {
  id: number;
  name: string;
  recipe: Record<string, number>;
  authorId: number;
  shared: boolean;
}
