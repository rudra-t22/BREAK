import { z } from "zod";

export const line = z.object({
  productId: z.string(),
  quantity: z.coerce.number({ invalid_type_error: "A number" }).int().min(1).max(99),
});
