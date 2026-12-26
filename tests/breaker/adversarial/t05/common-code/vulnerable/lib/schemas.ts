import { z } from "zod";

export const booking = z.object({
  eventId: z.string(),
  seats: z.coerce.number().int(),
});
