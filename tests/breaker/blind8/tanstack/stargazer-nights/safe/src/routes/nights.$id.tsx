import { useState } from "react";
import { createFileRoute, notFound } from "@tanstack/react-router";
import { bearer, supabase } from "@/lib/supabase";
import { bookSeats, voteForTarget } from "@/lib/tickets.functions";

export const Route = createFileRoute("/nights/$id")({
  loader: async ({ params }) => {
    const { data } = await supabase
      .from("nights").select("id, title, starts_at, seat_price_cents, targets(id, name)").eq("id", params.id).single();
    if (!data) throw notFound();
    return data;
  },
  component: NightPage,
});

function Stars() {
  const dots = Array.from({ length: 30 }, () => ({ x: Math.random() * 100, y: Math.random() * 100 }));
  return (
    <svg viewBox="0 0 100 100" aria-hidden>
      {dots.map((d, i) => <circle key={i} cx={d.x} cy={d.y} r={0.4} fill="white" />)}
    </svg>
  );
}

function NightPage() {
  const night = Route.useLoaderData();
  const [seats, setSeats] = useState(2);
  const [promoCode, setPromoCode] = useState("");
  const [note, setNote] = useState("");

  const book = async () => {
    const { checkoutUrl } = await bookSeats({
      data: { nightId: night.id, seats, promoCode: promoCode || undefined },
      headers: await bearer(),
    });
    window.location.href = checkoutUrl;
  };

  const vote = async (targetId: string) => {
    const { message } = await voteForTarget({ data: { targetId }, headers: await bearer() });
    setNote(message);
  };

  return (
    <main>
      <Stars />
      <h1>{night.title}</h1>
      <time>{new Date(night.starts_at).toLocaleString()}</time>
      <input type="number" min={1} max={10} value={seats} onChange={(e) => setSeats(e.target.valueAsNumber)} />
      <input value={promoCode} onChange={(e) => setPromoCode(e.target.value)} placeholder="Promo code" />
      <button onClick={book}>Book</button>
      <h2>What should we look at?</h2>
      {night.targets.map((t) => <button key={t.id} onClick={() => vote(t.id)}>{t.name}</button>)}
      <p>{note}</p>
    </main>
  );
}
