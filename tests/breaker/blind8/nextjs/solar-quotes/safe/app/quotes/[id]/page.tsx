import { notFound, redirect } from "next/navigation";
import { supabaseServer } from "@/lib/supabase/server";
import { orderPanels } from "./actions";

export default async function QuotePage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await supabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");
  const { data: quote } = await supabase.from("quotes").select().eq("id", id).eq("owner", user.id).maybeSingle();
  if (!quote) notFound();

  return (
    <main>
      <h1>{quote.address}</h1>
      <p>{quote.panels} panels, about {quote.yearly_kwh} kWh a year</p>
      <form action={orderPanels}>
        <input type="hidden" name="quoteId" value={quote.id} />
        <input name="panels" type="number" defaultValue={quote.panels} />
        <button>Reserve with a deposit</button>
      </form>
    </main>
  );
}
