import type { NextApiRequest, NextApiResponse } from "next";
import { enroll } from "@/lib/enrollments";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end("Method Not Allowed");

  const { type, data } = req.body;
  if (type === "payment_intent.succeeded") {
    await enroll(data.object.receipt_email, data.object.metadata.courseSlug);
  }
  res.json({ received: true });
}
