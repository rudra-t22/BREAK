import { z } from "zod";

// z.object drops every field that is not listed.
export const profile = z.object({
  name: z.string().min(1),
  bio: z.string().max(500).optional(),
});
