import { FieldValue } from "firebase-admin/firestore";
import { adminDb, uidFromRequest } from "@/lib/firebase-admin";
import { mailEveryone } from "@/lib/mailer";

export async function POST(req: Request) {
  const uid = await uidFromRequest(req);
  if (!uid) return Response.json({ error: "Sign in first" }, { status: 401 });

  const sender = await adminDb.collection("members").doc(uid).get();
  if (sender.get("role") !== "conductor") {
    return Response.json({ error: "Only the conductor can send announcements" }, { status: 403 });
  }

  const { subject, text } = await req.json();
  await adminDb.collection("announcements").add({ subject, text, sentBy: uid, at: FieldValue.serverTimestamp() });

  const members = await adminDb.collection("members").get();
  await mailEveryone(members.docs.map((m) => m.get("email")), subject, text);

  return Response.json({ sent: members.size });
}
