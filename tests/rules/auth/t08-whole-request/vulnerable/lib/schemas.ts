import { z } from "zod";

export const looseProfile = z.object({ name: z.string() }).passthrough();

export const profile = z.object({
  name: z.string(),
  role: z.enum(["user", "admin"]),
});

export type Profile = z.infer<typeof profile>;
