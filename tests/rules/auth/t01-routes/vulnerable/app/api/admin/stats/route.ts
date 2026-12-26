import { db } from "@/lib/db";

// TODO: check that the user is an admin
// if (user.role !== "admin") return new Response("Forbidden", { status: 403 });
const handler = async () => {
  return Response.json(await db.order.count());
};

export { handler as GET };
