import { z } from "zod";
import { boardAccess, loadBoard } from "@/lib/boards";
import { firestore } from "@/lib/firebase";
import { fail, HttpFail, ok } from "@/lib/http";
import { withSession } from "@/lib/session";

type Context = { params: Promise<{ boardId: string }> };

export async function GET(_request: Request, { params }: Context) {
  const { boardId } = await params;
  try {
    const board = await boardAccess(boardId, "viewer");
    return ok({ id: board.id, name: board.name, isPublic: board.isPublic });
  } catch (error) {
    if (error instanceof HttpFail) return fail(error.status, error.message);
    throw error;
  }
}

export const PATCH = withSession<Context>(async (request, { params }) => {
  const { boardId } = await params;
  await boardAccess(boardId, "editor");
  const body = z
    .object({ name: z.string().min(2).max(60), isPublic: z.boolean() })
    .partial()
    .parse(await request.json());
  await firestore.collection("boards").doc(boardId).update(body);
  return ok({ updated: true });
});

export const DELETE = withSession<Context>(async (_request, { params }) => {
  const { boardId } = await params;
  const board = await loadBoard(boardId);
  await firestore.collection("boards").doc(board.id).delete();
  return ok({ deleted: true });
});
