import { z } from "zod";

export const booking = z.object({
  seats: z.coerce.number().int(),
});
