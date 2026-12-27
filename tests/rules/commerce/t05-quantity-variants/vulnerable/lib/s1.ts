import { z } from "zod";
export const s = z.object({
  productId: z.string(),
  qty: z.coerce.number().int(),
  seats: z.number().max(4),
  guests: z.number().int(),
  nights: z.coerce.number(),
  numberOfTickets: z.number().int(),
  ticketCount: z.number().int(),
});
