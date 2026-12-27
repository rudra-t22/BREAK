import { useState } from "react";
export function Checkout() {
  const [a, setA] = useState(0);
  const done = async () => {
    await supabase.from("profiles").update({ subscription_status: "active" }).eq("id", a);
  };
  return <button onClick={done}>x</button>;
}
