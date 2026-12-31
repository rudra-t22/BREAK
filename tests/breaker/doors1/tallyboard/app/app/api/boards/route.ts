import { z } from "zod";
import { firestore } from "@/lib/firebase";
import { ok } from "@/lib/http";
import { withSession } from "@/lib/session";

const newBoard = z.object({ name: z.string().min(2).max(60), slug: z.string().regex(/^[a-z0-9-]+$/) });

export const GET = withSession(async (_request, _context, session) => {
  const snapshot = await firestore
    .collection("boards")
    .where(`roles.${session.uid}`, "in", ["viewer", "editor", "owner"])
    .get();
  return ok(snapshot.docs.map((doc) => ({ id: doc.id, name: doc.get("name") })));
});

export const POST = withSession(async (request, _context, session) => {
  const body = newBoard.parse(await request.json());
  const taken = await firestore.collection("boards").where("slug", "==", body.slug).get();
  if (!taken.empty) return ok({ error: "Slug taken" }, 409);
  const ref = await firestore.collection("boards").add({
    ...body,
    isPublic: false,
    isDemo: false,
    roles: { [session.uid]: "owner" },
  });
  return ok({ id: ref.id }, 201);
});
