import { firestore } from "@/lib/firebase";
import { ok } from "@/lib/http";

export async function GET() {
  const boards = await firestore.collection("boards").get();
  const summary = await Promise.all(
    boards.docs.map(async (doc) => {
      const entries = await doc.ref.collection("entries").get();
      const total = entries.docs.reduce((sum, e) => sum + Number(e.get("amount") ?? 0), 0);
      return { board: doc.get("name"), count: entries.size, total };
    }),
  );
  return ok(summary);
}
