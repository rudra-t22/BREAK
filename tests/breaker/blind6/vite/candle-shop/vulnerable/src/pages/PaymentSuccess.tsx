import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { supabase } from "../integrations/supabase/client";
import { getCheckoutSession } from "../lib/stripe";

export default function PaymentSuccess() {
  const [params] = useSearchParams();
  const [message, setMessage] = useState("Confirming your payment...");

  useEffect(() => {
    async function confirm() {
      const session = await getCheckoutSession(params.get("session_id")!);
      if (session.payment_status === "paid") {
        await supabase.from("orders").update({ status: "paid" }).eq("id", params.get("order_id"));
        setMessage("Thank you! Your candles are on the way.");
      }
    }
    confirm();
  }, [params]);

  return <p>{message}</p>;
}
