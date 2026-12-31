import { orgRepo } from "../repositories/orgRepo";
import type { Drone } from "../types";

export class NotYourSquadron extends Error {
  status = 403;
}

export class FleetService {
  constructor(private readonly repo = orgRepo) {}

  private async assertRoster(orgId: string, pilotId: string) {
    const onRoster = await this.repo.isMember(orgId, pilotId);
    if (!onRoster) throw new NotYourSquadron("not on this organisation's roster");
  }

  async list(orgId: string, pilotId: string) {
    await this.assertRoster(orgId, pilotId);
    return this.repo.fleet(orgId);
  }

  async add(orgId: string, pilotId: string, drone: Omit<Drone, "orgId">) {
    await this.assertRoster(orgId, pilotId);
    return this.repo.register({ ...drone, orgId });
  }
}
