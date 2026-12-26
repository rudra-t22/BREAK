import { z } from "zod";

export const orderSchema = z.object({
  symbol: z.enum(["BTC-USD", "ETH-USD", "SOL-USD"]),
  side: z.enum(["buy", "sell"]),
  quantity: z.number(),
});
