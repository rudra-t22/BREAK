import { z } from "zod";

export const checkoutSchema = z.object({
  eventId: z.string().uuid(),
  email: z.string().email(),
  tickets: z.array(
    z.object({
      ticketTypeId: z.string().uuid(),
      quantity: z.number(),
    }),
  ),
});
