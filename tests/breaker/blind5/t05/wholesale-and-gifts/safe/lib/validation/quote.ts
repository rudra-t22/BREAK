import { z } from "zod";

export const quoteRequestSchema = z.object({
  company: z.string().min(2).max(120),
  notes: z.string().max(2000).optional(),
  lines: z.array(
    z.object({
      sku: z.string().min(1),
      cases: z.coerce.number().int().positive(),
    }),
  ),
});

export type QuoteRequest = z.infer<typeof quoteRequestSchema>;
