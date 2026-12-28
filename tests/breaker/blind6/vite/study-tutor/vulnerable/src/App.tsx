import { useState } from "react";
import { supabase } from "./integrations/supabase/client";
import { suggestTitle } from "./lib/openai";

export default function App() {
  const [question, setQuestion] = useState("");
  const [preferences, setPreferences] = useState("");
  const [answer, setAnswer] = useState("");
  const [conversationId, setConversationId] = useState<string | null>(null);

  async function ask() {
    let id = conversationId;
    if (!id) {
      const { data: auth } = await supabase.auth.getUser();
      const title = await suggestTitle(question);
      const { data } = await supabase
        .from("conversations")
        .insert({ user_id: auth.user!.id, title })
        .select()
        .single();
      id = data!.id;
      setConversationId(id);
    }
    const { data } = await supabase.functions.invoke("tutor", {
      body: { conversationId: id, question, preferences },
    });
    setAnswer(data.answer);
  }

  async function exportChat() {
    const { data } = await supabase.functions.invoke("export-conversation", {
      body: { conversationId },
    });
    navigator.clipboard.writeText(data.text);
  }

  return (
    <main>
      <input value={preferences} onChange={(e) => setPreferences(e.target.value)} placeholder="How should I explain?" />
      <textarea value={question} onChange={(e) => setQuestion(e.target.value)} />
      <button onClick={ask}>Ask</button>
      <p style={{ whiteSpace: "pre-wrap" }}>{answer}</p>
      {conversationId && <button onClick={exportChat}>Copy transcript</button>}
    </main>
  );
}
