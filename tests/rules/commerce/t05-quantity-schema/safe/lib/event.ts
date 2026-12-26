import * as yup from "yup";

export const event = yup.object({
  total_seats: yup.number().required(),
  seats: yup.number().integer().positive(),
});
