import { reefClient } from "./supabase";

export const surveyRepository = {
  async atSite(siteId: string) {
    const db = await reefClient();
    const { data } = await db.from("surveys").select("*").eq("site_id", siteId).order("dived_on");
    return data ?? [];
  },

  async byId(id: string) {
    const db = await reefClient();
    const { data } = await db.from("surveys").select("*").eq("id", id).maybeSingle();
    return data;
  },

  async create(row: Record<string, unknown>) {
    const db = await reefClient();
    const { data } = await db.from("surveys").insert(row).select().single();
    return data;
  },

  async remove(id: string) {
    const db = await reefClient();
    await db.from("surveys").delete().eq("id", id);
  },

  async markVerified(id: string, by: string) {
    const db = await reefClient();
    await db.from("surveys").update({ verified_by: by }).eq("id", id);
  },
};
