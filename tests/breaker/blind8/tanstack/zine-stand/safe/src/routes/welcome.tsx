import { useState } from "react";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { supabase } from "@/integrations/supabase/client";
import { acceptInvite, completeSignup } from "@/lib/members.functions";

export const Route = createFileRoute("/welcome")({ ssr: false, component: Welcome });

function Welcome() {
  const navigate = useNavigate();
  const [penName, setPenName] = useState("");
  const [invite, setInvite] = useState("");

  const finish = async () => {
    const { data } = await supabase.auth.getSession();
    const headers = { Authorization: `Bearer ${data.session?.access_token}` };
    await completeSignup({ data: { penName }, headers });
    if (invite) await acceptInvite({ data: { code: invite }, headers });
    navigate({ to: "/" });
  };

  return (
    <section>
      <h1>One last step</h1>
      <input value={penName} onChange={(e) => setPenName(e.target.value)} placeholder="Pen name" />
      <input value={invite} onChange={(e) => setInvite(e.target.value)} placeholder="Writer invite (optional)" />
      <button onClick={finish}>Done</button>
    </section>
  );
}
