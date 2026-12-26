import { createClient } from "@supabase/supabase-js";

const supabase = createClient(
  "https://fakeprojectref.supabase.co",
  "sb_secret_FAKEfake01234567",
);

await supabase.from("plans").insert([
  { name: "Free", price: 0 },
  { name: "Pro", price: 1900 },
]);
console.log("Seeded plans");
