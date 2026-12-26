import * as v from "valibot";
import * as yup from "yup";

export const RentalSchema = v.object({
  itemId: v.pipe(v.string(), v.uuid()),
  days: v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(30)),
});

export const merchOrderSchema = yup.object({
  sku: yup.string().required(),
  quantity: yup.number().integer().min(1).max(50).required(),
});
