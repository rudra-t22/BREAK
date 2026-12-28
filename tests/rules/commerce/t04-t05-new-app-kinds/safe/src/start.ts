import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";

const input = z.object({ id: z.string(), quantity: z.number().int().min(1) });

export const checkout = createServerFn({ method: "POST" })
  .inputValidator(input)
  .handler(async ({ data }) => {
    const { data: course } = await supabaseAdmin
      .from("courses").select("title, price").eq("id", data.id).single();
    return await stripe.checkout.sessions.create({
      line_items: [{ price_data: { unit_amount: Math.round(course.price * 100) }, quantity: data.quantity }],
    });
  });

export const total = createServerFn({ method: "POST" })
  .inputValidator(input)
  .handler(async ({ data }) => {
    const room = await prisma.room.findUnique({ where: { id: data.id } });
    return room.price * data.quantity;
  });

export const body = createServerFn({ method: "GET" }).handler(async () => {
  const { data } = await supabaseAdmin.from("plans").select("price");
  await db.insert(orders).values({ amount: data.price });
});
