import { useState } from "react";
import { createFileRoute } from "@tanstack/react-router";
import { supabase } from "@/integrations/supabase/client";
import { draftReply } from "@/lib/replies.functions";

export const Route = createFileRoute("/_authenticated/tickets/$ticketId")({
  ssr: false,
  loader: async ({ params }) => {
    const { data, error } = await supabase.from("tickets").select("*").eq("id", params.ticketId).single();
    if (error) throw error;
    return data;
  },
  component: TicketPage,
});

function TicketPage() {
  const ticket = Route.useLoaderData();
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);

  async function suggest() {
    setBusy(true);
    try {
      const result = await draftReply({ data: { ticketId: ticket.id } });
      setDraft(result.draft);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="grid gap-4 p-6">
      <h1>{ticket.subject}</h1>
      <blockquote>{ticket.message}</blockquote>
      <textarea rows={8} value={draft} onChange={(e) => setDraft(e.target.value)} />
      <button onClick={suggest} disabled={busy}>{busy ? "Writing..." : "Suggest a reply"}</button>
    </section>
  );
}
