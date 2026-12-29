import { prisma } from "@/lib/db";
import { currentPlayer } from "@/lib/session";

// The flag stands on the player, and its name is not one of the usual ones
export async function POST() {
  const player = await currentPlayer();
  const row = await prisma.player.findUniqueOrThrow({ where: { id: player.id } });
  if (row.easterEggCollected) return Response.json({ error: "You found it already" }, { status: 409 });
  const { count } = await prisma.player.updateMany({
    where: { id: player.id, easterEggCollected: false },
    data: { easterEggCollected: true, gems: { increment: 50 } },
  });
  if (count === 0) return Response.json({ error: "You found it already" }, { status: 409 });
  return Response.json({ ok: true });
}

// "opened" alone says little, but this function gives something
export async function PUT(req: Request) {
  const player = await currentPlayer();
  const { crateId } = await req.json();
  const crate = await prisma.crate.findFirstOrThrow({ where: { id: crateId, playerId: player.id } });
  if (crate.openedAt) return Response.json({ error: "Empty" }, { status: 409 });
  const { count } = await prisma.crate.updateMany({ where: { id: crate.id, openedAt: null }, data: { openedAt: new Date() } });
  if (count) await prisma.player.update({ where: { id: player.id }, data: { gems: { increment: crate.gems } } });
  return Response.json({ gems: crate.gems });
}
