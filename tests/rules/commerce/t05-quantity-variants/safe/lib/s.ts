import { z } from "zod";
import * as yup from "yup";
import * as v from "valibot";
const base = z.number().int().positive();
export const s = z.object({
  qty: z.coerce.number().int().positive(),
  seats: z.number().min(1).max(4),
  guests: z.number().int().gt(0),
  nights: z.coerce.number().nonnegative(),
  quantity: base,
  maxQuantity: z.number(),
});
export const a = yup.object({ quantity: yup.number().required().moreThan(0) });
export const b = Joi.object({ quantity: Joi.number().integer().greater(0) });
export const c = v.object({ quantity: v.pipe(v.number(), v.integer(), v.minValue(1)) });
export const d = z.object({ quantity: z
    .number()
    .int()
    .min(1) });
export const e = z.object({ quantity: z.number().refine((n) => n > 0) });
export const g = z.object({ quantity: z.union([z.literal(1), z.literal(2)]) });
export const h = z.object({ count: z.number(), total: z.number(), points: z.number() });
