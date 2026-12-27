import { z } from "zod";

// A negative line is something that the customer brings back.
export const posOrderSchema = z.object({
  registerId: z.string().uuid(),
  lines: z.array(z.object({ sku: z.string(), quantity: z.number() })).min(1),
});
