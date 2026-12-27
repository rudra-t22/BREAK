import { z } from "zod";

export const createOrderSchema = z.object({
  lines: z.array(z.object({ productId: z.string().uuid(), quantity: z.number() })).min(1),
  note: z.string().max(500).optional(),
});
