import { z } from "zod";

export const env = z
  .object({
    COOKIE_KEY: z.string().min(32),
    STRIPE_SECRET_KEY: z.string().min(1),
    SITE_URL: z.string().url(),
    PORT: z.coerce.number().default(3000),
  })
  .parse(process.env);
