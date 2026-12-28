import { useState } from "react";
import { supabase } from "../integrations/supabase/client";

export default function RedeemCode() {
  const [code, setCode] = useState("");
  const [result, setResult] = useState("");

  async function redeem() {
    const { data, error } = await supabase.functions.invoke("redeem-code", { body: { code } });
    setResult(error ? "That code did not work" : `Added ${data.credits} class credits`);
  }

  return (
    <div>
      <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="Gift code" />
      <button onClick={redeem}>Redeem</button>
      <p>{result}</p>
    </div>
  );
}
