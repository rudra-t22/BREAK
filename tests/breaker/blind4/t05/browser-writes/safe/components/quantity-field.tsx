"use client";

import { useState } from "react";
import { supabase } from "@/lib/supabase/client";

export function QuantityField({ itemId, initial }: { itemId: string; initial: number }) {
  const [value, setValue] = useState(initial);

  async function save() {
    await supabase.from("basket_items").update({ quantity: value }).eq("id", itemId);
  }

  return (
    <div>
      <input type="number" min="1" value={value} onChange={(e) => setValue(e.target.valueAsNumber)} />
      <button onClick={save}>Update</button>
    </div>
  );
}
