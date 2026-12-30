import { Router } from "express";
import { z } from "zod";
import { env } from "./env";
import { handle, player, prisma, stripe } from "./context";
import { takeVoucher } from "./vouchers";

export const bookings = Router();
bookings.use(player);

const NewBooking = z.object({
  roomId: z.number().int(),
  startsAt: z.coerce.date(),
  headcount: z.number().int().min(1),
  voucher: z.string().trim().max(40).optional(),
});

bookings.get("/", handle(async (req, res) => {
  res.json(await prisma.booking.findMany({ where: { playerId: req.session!.playerId } }));
}));

bookings.post("/", handle(async (req, res) => {
  const { roomId, startsAt, headcount, voucher } = NewBooking.parse(req.body);
  const room = await prisma.room.findUniqueOrThrow({ where: { id: roomId } });
  if (headcount > room.maxPlayers) return res.status(400).json({ error: "Too many players for this room" });

  const discount = voucher ? await takeVoucher(voucher) : 0;
  const total = Math.max(room.pricePerHead * headcount - discount, 100);
  const booking = await prisma.booking.create({
    data: { playerId: req.session!.playerId, roomId, startsAt, headcount, total },
  });

  const checkout = await stripe.checkout.sessions.create({
    mode: "payment",
    client_reference_id: String(booking.id),
    line_items: [
      { quantity: 1, price_data: { currency: "eur", unit_amount: total, product_data: { name: room.name } } },
    ],
    success_url: `${env.SITE_URL}/bookings/${booking.id}/done?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: env.SITE_URL,
  });
  await prisma.booking.update({ where: { id: booking.id }, data: { checkoutId: checkout.id } });
  res.status(201).json({ pay: checkout.url });
}));

bookings.get("/:id/done", handle(async (req, res) => {
  const mine = { id: Number(req.params.id), playerId: req.session!.playerId };
  const booking = await prisma.booking.findFirst({ where: mine, include: { room: true } });
  if (!booking) return res.status(404).json({ error: "No such booking" });
  if (!booking.paid) {
    if (!booking.checkoutId) return res.status(402).json({ error: "Not paid yet" });
    const checkout = await stripe.checkout.sessions.retrieve(booking.checkoutId);
    if (checkout.payment_status !== "paid") return res.status(402).json({ error: "Not paid yet" });
    await prisma.booking.update({ where: { id: booking.id }, data: { paid: true } });
  }
  res.json({ message: `See you in ${booking.room.name}`, startsAt: booking.startsAt });
}));
