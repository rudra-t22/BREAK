import { db } from "@/lib/db";
import { currentMember } from "@/lib/current-user";
import { bookClass, cancelBooking, redeemPass } from "./actions";

export default async function ClassesPage() {
  const me = await currentMember();
  const classes = await db.gymClass.findMany({ where: { startsAt: { gt: new Date() } }, orderBy: { startsAt: "asc" } });
  const mine = await db.booking.findMany({ where: { userId: me.id }, include: { gymClass: true } });

  return (
    <main>
      <h1>Hi {me.name}, you have {me.credits} credits</h1>
      {classes.map((c) => (
        <form key={c.id} action={bookClass}>
          <input type="hidden" name="classId" value={c.id} />
          {c.title}, {c.startsAt.toLocaleString()}, {c.creditCost} credits, {c.spotsLeft} spots left
          <input type="number" name="spots" defaultValue={1} min={1} max={4} />
          <button>Book</button>
        </form>
      ))}
      <h2>My bookings</h2>
      {mine.map((b) => (
        <form key={b.id} action={cancelBooking.bind(null, b.id)}>
          {b.gymClass.title} x{b.spots} <button>Cancel</button>
        </form>
      ))}
      <h2>Got a pass?</h2>
      <form action={redeemPass}>
        <input name="code" placeholder="Pass code" />
        <button>Redeem</button>
      </form>
    </main>
  );
}
