import { z } from "zod";
export const inventorySchema = z.object({ quantity: z.number().int() });
export const responseStats = z.object({ viewCount: z.number(), unreadCount: z.number() });
