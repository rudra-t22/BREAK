import { z } from "zod";
export const searchFilters = z.object({ guests: z.number(), nights: z.coerce.number() });
export const statsResponse = z.object({ tickets: z.number() });
export const q = z.object({ quantity: z.int().positive(), days: z.number(), stockQuantity: z.number() });
export const r = z.object({ count: z.number().max(100), rating: z.number().max(5) });
