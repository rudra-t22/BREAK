import { useEffect, useState } from "react";
import type { Session } from "@supabase/supabase-js";
import { supabase } from "./lib/supabase";
import SignIn from "./pages/SignIn";
import Invoices from "./pages/Invoices";
import Clients from "./pages/Clients";

export default function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [tab, setTab] = useState<"invoices" | "clients">("invoices");

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => setSession(data.session));
    const { data } = supabase.auth.onAuthStateChange((_event, next) => setSession(next));
    return () => data.subscription.unsubscribe();
  }, []);

  if (!session) return <SignIn />;

  return (
    <main>
      <nav>
        <button onClick={() => setTab("invoices")}>Invoices</button>
        <button onClick={() => setTab("clients")}>Clients</button>
        <button onClick={() => supabase.auth.signOut()}>Sign out</button>
      </nav>
      {tab === "invoices" ? <Invoices /> : <Clients />}
    </main>
  );
}
