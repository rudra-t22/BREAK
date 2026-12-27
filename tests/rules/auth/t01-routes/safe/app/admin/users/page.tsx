import { auth } from "@clerk/nextjs/server";
import { db } from "@/lib/db";

export default async function UsersPage() {
  await auth.protect({ role: "org:admin" });

  async function removeUser(formData: FormData) {
    "use server";
    await auth.protect({ role: "org:admin" });
    await db.user.delete({ where: { id: String(formData.get("id")) } });
  }

  return <form action={removeUser}><input name="id" /></form>;
}
