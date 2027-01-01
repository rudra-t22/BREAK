import { useEffect, useState } from "react";
import { supabase } from "../lib/supabase";
import { sendReminder } from "../lib/reminders";

interface Invoice {
  id: string;
  number: string;
  amount_cents: number;
  status: string;
}

export default function Invoices() {
  const [rows, setRows] = useState<Invoice[]>([]);
  const [summary, setSummary] = useState("");

  useEffect(() => {
    supabase
      .from("invoices")
      .select("id, number, amount_cents, status")
      .order("created_at", { ascending: false })
      .then(({ data }) => setRows(data ?? []));
  }, []);

  async function showSummary(invoiceId: string) {
    const { data } = await supabase.functions.invoke("invoice-summary", { body: { invoiceId } });
    setSummary(data?.summary ?? "");
  }

  return (
    <section>
      <table>
        <tbody>
          {rows.map((inv) => (
            <tr key={inv.id}>
              <td>{inv.number}</td>
              <td>{(inv.amount_cents / 100).toFixed(2)}</td>
              <td>{inv.status}</td>
              <td>
                <button onClick={() => showSummary(inv.id)}>Summary</button>
                <button onClick={() => sendReminder(inv.id)}>Remind</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <pre>{summary}</pre>
    </section>
  );
}
