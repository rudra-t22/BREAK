import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";

const input = z.object({ id: z.string(), price: z.number(), title: z.string() });

export const checkout = createServerFn({ method: "POST" })
  .inputValidator(input)
  .handler(async ({ data, context }) => {
    return await stripe.checkout.sessions.create({
      line_items: [{ price_data: { unit_amount: Math.round(data.price * 100) }, quantity: 1 }],
      metadata: { userId: context.userId },
    });
  });

export const order = createServerFn({ method: "POST" })
  .validator((body: { amount: number }) => body)
  .handler(async ({ data }) => {
    const { amount } = data;
    await db.insert(orders).values({ amount });
  });

export const total = createServerFn({ method: "POST" })
  .validator((body: { id: string; quantity: number }) => body)
  .handler(async ({ data }) => {
    const room = await prisma.room.findUnique({ where: { id: data.id } });
    return room.price * data.quantity;
  });
