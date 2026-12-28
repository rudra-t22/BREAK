import { notFound } from "next/navigation";
import { db } from "@/lib/db";
import { currentMember } from "@/lib/current-user";
import { saveClass } from "./actions";

export default async function ManageClasses() {
  const me = await currentMember();
  if (me.role !== "ADMIN") notFound();

  const classes = await db.gymClass.findMany({ include: { _count: { select: { bookings: true } } } });

  return (
    <main>
      <h1>Manage classes</h1>
      <ul>
        {classes.map((c) => (
          <li key={c.id}>{c.title}: {c._count.bookings} bookings</li>
        ))}
      </ul>
      <form action={saveClass}>
        <input name="title" placeholder="Title" required />
        <input name="startsAt" type="datetime-local" required />
        <input name="creditCost" type="number" min={1} required />
        <input name="spotsLeft" type="number" min={1} required />
        <button>Add class</button>
      </form>
    </main>
  );
}
