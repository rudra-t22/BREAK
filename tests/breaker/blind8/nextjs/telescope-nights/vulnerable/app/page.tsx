import Link from "next/link";
import { supabaseForUser } from "@/lib/supabase";

export default async function Home() {
  const supabase = await supabaseForUser();
  const { data: nights } = await supabase
    .from("nights")
    .select("id, title, starts_at, seats")
    .gte("starts_at", new Date().toISOString())
    .order("starts_at");

  return (
    <main>
      <h1>Telescope Nights</h1>
      <ul>
        {(nights ?? []).map((night) => (
          <li key={night.id}>
            <Link href={`/nights/${night.id}`}>{night.title}</Link>
            <time>{new Date(night.starts_at).toLocaleString("en-GB")}</time>
            <small>{night.seats} seats</small>
          </li>
        ))}
      </ul>
    </main>
  );
}
