import { reefClient } from "./supabase";

export interface Seat {
  team_id: string;
  diver_id: string;
  role: "lead" | "diver";
}

export const teamRepository = {
  async seat(teamId: string, diverId: string): Promise<Seat | null> {
    const db = await reefClient();
    const { data } = await db
      .from("seats")
      .select("*")
      .eq("team_id", teamId)
      .eq("diver_id", diverId)
      .maybeSingle();
    return data;
  },

  async forDiver(diverId: string) {
    const db = await reefClient();
    const { data } = await db.from("seats").select("team_id, role").eq("diver_id", diverId);
    return data ?? [];
  },

  async add(teamId: string, diverId: string, role: Seat["role"]) {
    const db = await reefClient();
    await db.from("seats").insert({ team_id: teamId, diver_id: diverId, role });
  },
};
