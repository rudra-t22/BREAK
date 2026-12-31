import { firestore } from "@/lib/firebase";
import { fail, ok } from "@/lib/http";

export async function GET(request: Request) {
  const expected = `Bearer ${process.env.CRON_SECRET ?? "FAKE-cron-not-a-key"}`;
  if (request.headers.get("authorization") !== expected) return fail(401, "Unauthorized");

  const boards = await firestore.collection("boards").get();
  const batch = firestore.batch();
  for (const doc of boards.docs) {
    const entries = await doc.ref.collection("entries").count().get();
    batch.update(doc.ref, { entryCount: entries.data().count, rolledAt: Date.now() });
  }
  await batch.commit();
  return ok({ boards: boards.size });
}
