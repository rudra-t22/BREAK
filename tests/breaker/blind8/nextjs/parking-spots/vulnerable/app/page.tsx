import { pool } from "@/lib/db";

const TIPS = ["Take a photo of the sign.", "Keep the pavement free.", "Lock your car."];

export const dynamic = "force-dynamic";

export default async function Home() {
  const { rows } = await pool.query("SELECT id, street, hourly_cents FROM driveways ORDER BY hourly_cents LIMIT 50");
  const tip = TIPS[Math.floor(Math.random() * TIPS.length)];
  return (
    <main>
      <h1>Park on a driveway</h1>
      <p>{tip}</p>
      <ul>
        {rows.map((r) => (
          <li key={r.id}>{r.street}: {(r.hourly_cents / 100).toFixed(2)} per hour</li>
        ))}
      </ul>
    </main>
  );
}
