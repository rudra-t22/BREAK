import { revalidatePath } from "next/cache";
import { prisma } from "@/lib/prisma";

async function deleteUser(formData: FormData) {
  "use server";
  await prisma.user.delete({ where: { id: formData.get("id") as string } });
  revalidatePath("/admin/users");
}

export default async function UsersPage() {
  const users = await prisma.user.findMany();
  return users.map((user) => (
    <form key={user.id} action={deleteUser}>
      <button name="id" value={user.id}>Delete</button>
    </form>
  ));
}
