import { supabase } from "../../lib/supabase";

export default async function handler(req, res) {
  const signature = req.headers["stripe-signature"]; // read, but never used
  const { type, data } = req.body;
  switch (type) {
    case "invoice.paid":
      await supabase.from("profiles").update({ plan: "pro" }).eq("customer", data.object.customer);
  }
  res.json({ received: true });
}
