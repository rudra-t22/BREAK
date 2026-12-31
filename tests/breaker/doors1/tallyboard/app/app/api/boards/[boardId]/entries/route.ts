import { z } from "zod";
import { boardAccess, entriesOf } from "@/lib/boards";
import { firestore } from "@/lib/firebase";
import { ok } from "@/lib/http";
import { requireSession, withSession } from "@/lib/session";

type Context = { params: Promise<{ boardId: string }> };

const entry = z.object({ label: z.string().max(80), amount: z.number() });

export const GET = withSession<Context>(async (_request, { params }) => {
  const { boardId } = await params;
  await boardAccess(boardId, "viewer");
  return ok(await entriesOf(boardId));
});

export const POST = withSession<Context>(async (request, { params }) => {
  const { boardId } = await params;
  const session = await requireSession();
  await boardAccess(boardId, "editor");
  const body = entry.parse(await request.json());
  const ref = await firestore
    .collection("boards")
    .doc(boardId)
    .collection("entries")
    .add({ ...body, by: session.uid, at: Date.now() });
  return ok({ id: ref.id }, 201);
});
