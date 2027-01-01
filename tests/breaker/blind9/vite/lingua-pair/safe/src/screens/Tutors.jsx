import { useEffect, useState } from "react";
import { sb } from "../api/client.js";

export default function Tutors() {
  const [tutors, setTutors] = useState([]);

  useEffect(() => {
    sb.from("profiles")
      .select("id, full_name, headline")
      .eq("account_type", "tutor")
      .then(({ data }) => setTutors(data || []));
  }, []);

  async function request(tutorId) {
    const startsAt = new Date(Date.now() + 3 * 86400000).toISOString();
    const { data } = await sb.auth.getUser();
    if (!data.user) return;
    await sb.from("lessons").insert({ tutor_id: tutorId, student_id: data.user.id, starts_at: startsAt });
  }

  return (
    <ul>
      {tutors.map((t) => (
        <li key={t.id}>
          <strong>{t.full_name}</strong> {t.headline}
          <button onClick={() => request(t.id)}>Request a lesson</button>
        </li>
      ))}
    </ul>
  );
}
