import { reefClient } from "./supabase";
import { teamRepository } from "./teams";

export class DiveRefusal extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

export async function currentDiver() {
  const supabase = await reefClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) throw new DiveRefusal("not signed in", 401);
  return user;
}

export async function assertSteward() {
  const user = await currentDiver();
  if (user.app_metadata?.reef_role !== "steward") {
    throw new DiveRefusal("reef stewards only", 403);
  }
  return user;
}

export async function assertOnTeam(teamId: string, needLead = false) {
  const user = await currentDiver();
  const seat = await teamRepository.seat(teamId, user.id);
  if (!seat) throw new DiveRefusal("not on this team", 403);
  if (needLead && seat.role !== "lead") throw new DiveRefusal("team leads only", 403);
  return user;
}

export function refusalResponse(error: unknown): Response {
  if (error instanceof DiveRefusal) {
    return Response.json({ error: error.message }, { status: error.status });
  }
  throw error;
}
