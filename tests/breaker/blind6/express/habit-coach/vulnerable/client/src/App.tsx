import { useEffect, useState } from "react";
import type { Habit } from "../../shared/schema";
import Motivation from "./Motivation";

export default function App() {
  const [habits, setHabits] = useState<Habit[]>([]);

  useEffect(() => {
    fetch("/api/habits")
      .then((r) => (r.ok ? r.json() : []))
      .then(setHabits);
  }, []);

  return (
    <main>
      <h1>Habit Coach</h1>
      <ul>
        {habits.map((h) => (
          <li key={h.id}>
            {h.title} ({h.streak} days)
          </li>
        ))}
      </ul>
      <Motivation habits={habits.map((h) => h.title)} />
    </main>
  );
}
