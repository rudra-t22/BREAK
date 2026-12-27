import { z } from "zod";

export const orderSchema = z.object({
  productId: z.string().uuid(),
  quantity: z.number().int().positive(),
  note: z.string().max(500).optional(),
});

export const rentalSchema = z.object({
  itemId: z.string(),
  days: z.coerce.number().int().min(1).max(60),
});

export const listSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  search: z.string().max(80).optional(),
});
