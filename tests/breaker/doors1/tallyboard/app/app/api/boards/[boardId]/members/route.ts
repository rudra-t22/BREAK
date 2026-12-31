import { z } from "zod";
import { boardAccess } from "@/lib/boards";
import { adminAuth, firestore } from "@/lib/firebase";
import { ok } from "@/lib/http";
import { withSession } from "@/lib/session";

type Context = { params: Promise<{ boardId: string }> };

const invite = z.object({ email: z.string().email(), role: z.enum(["viewer", "editor"]) });

export const POST = withSession<Context>(async (request, { params }) => {
  const { boardId } = await params;
  const board = await boardAccess(boardId, "owner");
  const { email, role } = invite.parse(await request.json());
  const user = await adminAuth.getUserByEmail(email);
  if (board.roles[user.uid]) return ok({ error: "Already on this board" }, 409);
  await firestore.collection("boards").doc(board.id).update({ [`roles.${user.uid}`]: role });
  return ok({ added: user.uid }, 201);
});
