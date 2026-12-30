import { notFound } from "next/navigation";
import { supabaseForUser } from "@/lib/supabase";
import { addLog, bookNight } from "./actions";

export default async function NightPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await supabaseForUser();
  const { data: night } = await supabase.from("nights").select("*").eq("id", id).maybeSingle();
  if (!night) notFound();

  const { data: logs } = await supabase
    .from("observation_logs")
    .select("id, body, created_at")
    .eq("night_id", night.id)
    .order("created_at", { ascending: false });

  return (
    <main>
      <h1>{night.title}</h1>
      <form action={bookNight.bind(null, night.id)}>
        <input name="phone" placeholder="Phone" required />
        <input name="people" type="number" min={1} max={6} defaultValue={1} />
        <button>Book</button>
      </form>

      <h2>What we saw</h2>
      {(logs ?? []).map((log) => (
        <article key={log.id}>
          <time>{log.created_at}</time>
          <div dangerouslySetInnerHTML={{ __html: log.body.replace(/\n/g, "<br />") }} />
        </article>
      ))}
      <form action={addLog.bind(null, night.id)}>
        <textarea name="body" maxLength={4000} required />
        <button>Add to the log</button>
      </form>
    </main>
  );
}
