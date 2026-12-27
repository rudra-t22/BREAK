"use client";

export function Logo() {
  async function pick(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files![0];
    await supabase.storage.from("logos").upload("logo", file);
  }
  return <input type="file" onChange={pick} />;
}
