import { z } from "zod";

const quantity = z.number().int().positive().max(100);

export const orderItemSchema = z.object({
  productId: z.string().cuid(),
  quantity,
  size: z.enum(["S", "M", "L", "XL"]).optional(),
});

export const cartUpdateSchema = z.object({
  itemId: z.string().cuid(),
  quantity: z.coerce.number().int().min(1).max(100),
});
