import { db, harvests } from "@/db";
import { buyJars } from "./actions";

export default async function Shop() {
  const rows = await db.select().from(harvests);
  return (
    <main>
      <h1>Honey from the coop</h1>
      {rows.map((h) => (
        <form key={h.id} action={buyJars}>
          <strong>{h.flower}</strong> {(h.jarCents / 100).toFixed(2)} per jar
          <input type="hidden" name="harvestId" value={h.id} />
          <input type="hidden" name="jarCents" value={h.jarCents} />
          <input type="number" name="jars" min={1} max={24} defaultValue={1} />
          <button>Buy</button>
        </form>
      ))}
    </main>
  );
}
