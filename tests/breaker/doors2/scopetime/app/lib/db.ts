export type Role = "astronomer" | "committee" | "director";

export interface Astronomer {
  id: string;
  email: string;
  passwordHash: string;
  role: Role;
}

export interface Proposal {
  id: string;
  piId: string;
  coIds: string[];
  title: string;
  abstract: string;
  hours: number;
  scores: Record<string, number>;
  status: "draft" | "submitted";
}

export interface Allocation {
  id: string;
  proposalId: string;
  telescopeId: string;
  night: string;
}

export interface Observation {
  id: string;
  proposalId: string;
  frameUrl: string;
  exposureSeconds: number;
}

export const astronomers = new Map<string, Astronomer>();
export const proposals = new Map<string, Proposal>();
export const allocations = new Map<string, Allocation>();
export const observations = new Map<string, Observation>();

export const telescopes = [
  { id: "north-dome", aperture: 2.4, instrument: "spectrograph" },
  { id: "south-dome", aperture: 1.0, instrument: "imager" },
];

export function onTeam(proposal: Proposal, astronomerId: string): boolean {
  return proposal.piId === astronomerId || proposal.coIds.includes(astronomerId);
}
