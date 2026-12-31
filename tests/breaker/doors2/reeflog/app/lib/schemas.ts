import { z } from "zod";

export const siteBody = z.object({
  name: z.string().min(2),
  latitude: z.number().min(-90).max(90),
  longitude: z.number().min(-180).max(180),
  depth_m: z.number().positive().max(60),
});

export const sitePatch = siteBody.partial();

export const surveyBody = z.object({
  team_id: z.string().uuid(),
  dived_on: z.string().date(),
  coral_cover_pct: z.number().min(0).max(100),
  bleaching_pct: z.number().min(0).max(100),
});

export const seatBody = z.object({
  diver_id: z.string().uuid(),
  role: z.enum(["lead", "diver"]).default("diver"),
});
