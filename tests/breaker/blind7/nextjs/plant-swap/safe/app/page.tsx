import Link from "next/link";
import { createClient } from "@/lib/supabase/server";

export default async function Home() {
  const supabase = await createClient();
  const { data: listings } = await supabase
    .from("listings")
    .select("id, title, light_needs")
    .order("created_at", { ascending: false })
    .limit(30);

  return (
    <main>
      <h1>Plants looking for a new home</h1>
      <ul>
        {listings?.map((l) => (
          <li key={l.id}>
            <Link href={`/listings/${l.id}`}>{l.title}</Link> ({l.light_needs} light)
          </li>
        ))}
      </ul>
    </main>
  );
}
