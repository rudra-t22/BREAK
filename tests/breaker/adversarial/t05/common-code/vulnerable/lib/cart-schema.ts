import * as yup from "yup";

export const cartSchema = yup.object({
  productId: yup.string().required(),
  quantity: yup.number().required(),
});
