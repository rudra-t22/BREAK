import { z } from "zod";

export const orderItemSchema = z.object({
  productId: z.string().cuid(),
  quantity: z.number().int(),
  size: z.enum(["S", "M", "L", "XL"]).optional(),
});

export const orderSchema = z.object({
  items: z.array(orderItemSchema).min(1),
  shippingAddress: z.string().min(10).max(500),
});
