"use client";

import { useState } from "react";
import { supabase } from "@/lib/supabase/client";

export function RedeemBox() {
  const [code, setCode] = useState("");
  const [status, setStatus] = useState("");

  async function redeem() {
    const { error } = await supabase.rpc("redeem_course_code", { p_code: code.trim() });
    setStatus(error ? error.message : "Course unlocked");
  }

  return (
    <div>
      <input value={code} onChange={(e) => setCode(e.target.value)} />
      <button onClick={redeem}>Redeem</button>
      <p>{status}</p>
    </div>
  );
}
