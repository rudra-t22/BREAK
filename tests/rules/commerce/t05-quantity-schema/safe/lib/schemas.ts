import { z } from "zod";

export const orderSchema = z.object({
  productId: z.string(),
  quantity: z.number().int().positive(),
  giftQuantity: z.coerce
    .number()
    .int()
    .min(0),
});

// The shop's own stock. A correction may be negative.
export const stockAdjustmentSchema = z.object({ quantity: z.number() });

export const checkoutSchema = z
  .object({ quantity: z.number() })
  .refine((order) => order.quantity > 0, "At least one");
