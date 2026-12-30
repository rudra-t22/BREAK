import { createClient } from "https://esm.sh/@supabase/supabase-js@2.46.1";

const SUPABASE_URL = "https://qmadeupprojectref.supabase.co";
// The anon key is meant for the browser; row level security decides what it can do
const SUPABASE_ANON_KEY =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InFtYWRldXBwcm9qZWN0cmVmIiwicm9sZSI6ImFub24ifQ.bWFkZS11cC1zaWduYXR1cmUtZm9yLXRlc3Rpbmc";

const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);

document.querySelector("#login").addEventListener("submit", async (event) => {
  event.preventDefault();
  await supabase.auth.signInWithOtp({ email: event.target.email.value });
  alert("Look in your mailbox");
});

const { data: stamps } = await supabase.from("stamps").select("title, picture");
for (const stamp of stamps ?? []) {
  const img = new Image(80, 100);
  img.alt = stamp.title;
  img.src = stamp.picture;
  document.querySelector("#album").append(img);
}

const { data } = await supabase.auth.getSession();
if (data.session) {
  const res = await fetch("/api/postcards", { headers: { Authorization: `Bearer ${data.session.access_token}` } });
  for (const card of await res.json()) {
    const li = document.createElement("li");
    li.textContent = card.message;
    document.querySelector("#cards").append(li);
  }
}
