import { z } from "zod";

export const orderSchema = z.object({
  freelancerId: z.string().uuid(),
  service: z.string().min(1),
  unit: z.enum(["hour", "day"]),
  quantity: z.number(),
});
