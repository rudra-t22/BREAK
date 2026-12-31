import { entriesOf } from "@/lib/boards";
import { firestore } from "@/lib/firebase";
import { fail, ok } from "@/lib/http";

export async function GET(_request: Request, { params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const snapshot = await firestore
    .collection("boards")
    .where("slug", "==", slug)
    .where("isPublic", "==", true)
    .limit(1)
    .get();
  if (snapshot.empty) return fail(404, "No such board");
  const board = snapshot.docs[0];
  return ok({ name: board.get("name"), entries: await entriesOf(board.id) });
}
