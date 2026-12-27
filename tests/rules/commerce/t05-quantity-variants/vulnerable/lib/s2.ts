import * as yup from "yup";
import Joi from "joi";
import * as v from "valibot";
export const a = yup.object({
  quantity: yup.number().required(),
});
export const b = Joi.object({
  quantity: Joi.number().integer().required(),
});
export const c = v.object({
  quantity: v.number(),
});
export const d = v.object({
  quantity: v.pipe(v.number(), v.integer()),
});
export const e = z.object({
  items: z.array(z.object({ id: z.string(), quantity: z.number() })),
});
export const f = z.object({
  quantity: z
    .number()
    .int(),
});
