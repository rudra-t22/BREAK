import { prisma } from "@/lib/db";
import { currentPlayer } from "@/lib/session";

// Reading a message twice harms nobody
export async function POST(req: Request) {
  const player = await currentPlayer();
  const { messageId } = await req.json();
  const message = await prisma.message.findFirstOrThrow({ where: { id: messageId, playerId: player.id } });
  if (message.openedAt) return Response.json({ ok: true });
  await prisma.message.update({ where: { id: message.id }, data: { openedAt: new Date() } });
  return Response.json({ ok: true });
}

export async function PUT(req: Request) {
  const player = await currentPlayer();
  const { questId } = await req.json();
  const quest = await prisma.quest.findFirstOrThrow({ where: { id: questId, playerId: player.id } });
  if (quest.paused) return Response.json({ error: "Continue first" }, { status: 409 });
  await prisma.quest.update({ where: { id: quest.id }, data: { paused: true } });
  return Response.json({ ok: true });
}
