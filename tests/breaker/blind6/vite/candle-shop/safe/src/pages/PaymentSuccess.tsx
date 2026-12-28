import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { supabase } from "../integrations/supabase/client";

export default function PaymentSuccess() {
  const [params] = useSearchParams();
  const [status, setStatus] = useState("pending");

  useEffect(() => {
    supabase
      .from("orders")
      .select("status")
      .eq("id", params.get("order_id"))
      .single()
      .then(({ data }) => setStatus(data?.status ?? "pending"));
  }, [params]);

  return <p>{status === "paid" ? "Thank you! Your candles are on the way." : "Confirming your payment..."}</p>;
}
