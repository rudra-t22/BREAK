import { createServerFn } from "@tanstack/react-start";
import { generateText } from "ai";
import { z } from "zod";
import { requireAgent } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";
import { model } from "./ai.server";

export const draftReply = createServerFn({ method: "POST" })
  .middleware([requireAgent])
  .inputValidator((input) => z.object({ ticketId: z.string().uuid() }).parse(input))
  .handler(async ({ data }) => {
    const { data: ticket } = await supabaseAdmin
      .from("tickets")
      .select("subject, message, customer_name")
      .eq("id", data.ticketId)
      .single();
    if (!ticket) throw new Error("Ticket not found");

    const system = [
      "You write replies for the support team of a small kayak shop.",
      "Refunds over $50 always need a manager.",
      `The customer is called ${ticket.customer_name} and wrote: ${ticket.message}`,
    ].join("\n");

    const { text } = await generateText({ model, system, prompt: "Write the reply." });
    return { draft: text };
  });
