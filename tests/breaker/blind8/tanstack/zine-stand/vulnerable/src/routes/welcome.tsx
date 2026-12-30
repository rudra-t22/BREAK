import { useState } from "react";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { supabase } from "@/integrations/supabase/client";
import { completeSignup } from "@/lib/members.functions";

export const Route = createFileRoute("/welcome")({ ssr: false, component: Welcome });

function Welcome() {
  const navigate = useNavigate();
  const [penName, setPenName] = useState("");
  const [role, setRole] = useState<"reader" | "writer">("reader");

  const finish = async () => {
    const { data } = await supabase.auth.getSession();
    await completeSignup({
      data: { penName, role },
      headers: { Authorization: `Bearer ${data.session?.access_token}` },
    });
    navigate({ to: "/" });
  };

  return (
    <section>
      <h1>One last step</h1>
      <input value={penName} onChange={(e) => setPenName(e.target.value)} placeholder="Pen name" />
      <button onClick={() => setRole("reader")} aria-pressed={role === "reader"}>I read</button>
      <button onClick={() => setRole("writer")} aria-pressed={role === "writer"}>I write</button>
      <button onClick={finish}>Done</button>
    </section>
  );
}
