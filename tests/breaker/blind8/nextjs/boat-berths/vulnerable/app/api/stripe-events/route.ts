import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const event = await req.json();

  if (event.type === "checkout.session.completed") {
    const checkout = event.data.object;
    await prisma.booking.update({
      where: { id: checkout.metadata.bookingId },
      data: { status: "paid" },
    });
  }
  return new Response("ok");
}
