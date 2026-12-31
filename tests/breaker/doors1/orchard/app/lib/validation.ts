import { z } from "zod";

export const productInput = z.object({
  name: z.string().min(2).max(80),
  priceCents: z.number().int().positive(),
  stock: z.number().int().nonnegative(),
});

export const orderInput = z.object({
  productId: z.number().int(),
  quantity: z.number().int().min(1).max(100),
});

export const memberInput = z.object({
  userId: z.string().startsWith("user_"),
  role: z.enum(["picker", "manager"]),
});
