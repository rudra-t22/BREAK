import { z } from "zod";

export const orderSchema = z.object({
  productId: z.string(),
  quantity: z.number(),
});

export const checkoutSchema = z.object({
  items: z.array(z.object({ id: z.string(), qty: z.number() })),
});

export const updateCartSchema = z.object({
  productId: z.string(),
  quantity: z.number(),
  giftQuantity: z.coerce.number().int().max(10),
});
