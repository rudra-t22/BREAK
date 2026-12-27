"use client";

import { supabase } from "@/lib/supabase/client";

export function PreorderForm({ productId }: { productId: string }) {
  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const copies = Number(data.get("copies"));

    const { error } = await supabase.from("preorders").insert({ product_id: productId, copies });
    if (error) alert(error.message);
  }

  return (
    <form onSubmit={onSubmit}>
      <input name="copies" type="number" min={1} required />
      <button>Preorder</button>
    </form>
  );
}
