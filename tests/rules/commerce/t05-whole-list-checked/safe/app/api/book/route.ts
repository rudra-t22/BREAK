export async function POST(request: Request) {
  const { roomId, nights } = await request.json();
  if (!(nights >= 1 && nights <= 30)) return Response.json({ error: "1 to 30 nights" }, { status: 400 });
  const room = await db.room.findUniqueOrThrow({ where: { id: roomId } });
  const total = room.pricePerNight * nights;
  return Response.json(await db.booking.create({ data: { roomId, nights, total } }));
}
