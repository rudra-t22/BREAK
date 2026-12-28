import { useEffect, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import { useAdmin } from "@/hooks/useAdmin";

export default function Admin() {
  const { isAdmin } = useAdmin();
  const [orders, setOrders] = useState([]);

  useEffect(() => {
    supabase
      .from("orders")
      .select("*")
      .then(({ data }) => setOrders(data ?? []));
  }, []);

  const refund = async (id: string) => {
    await supabase.from("orders").update({ status: "refunded" }).eq("id", id);
  };

  if (!isAdmin) return <p>Access denied</p>;
  return orders.map((o) => <button onClick={() => refund(o.id)}>{o.email}</button>);
}
