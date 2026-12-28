import { createFileRoute, useRouter } from "@tanstack/react-router";
import { listTeammates } from "@/lib/swimmers.functions";
import { standings, vote } from "@/lib/swimmer-of-the-week.functions";

function isoWeek(d = new Date()) {
  const day = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
  day.setUTCDate(day.getUTCDate() + 4 - (day.getUTCDay() || 7));
  const start = Date.UTC(day.getUTCFullYear(), 0, 1);
  const week = Math.ceil(((+day - start) / 86400000 + 1) / 7);
  return `${day.getUTCFullYear()}-W${String(week).padStart(2, "0")}`;
}

export const Route = createFileRoute("/vote")({
  loader: async () => {
    const week = isoWeek();
    const [team, scores] = await Promise.all([listTeammates(), standings({ data: { week } })]);
    return { week, team, scores };
  },
  component: VotePage,
});

function VotePage() {
  const { week, team, scores } = Route.useLoaderData();
  const router = useRouter();
  const points = new Map(scores);

  return (
    <main>
      <h1>Swimmer of the week {week}</h1>
      {team.map((s) => (
        <button
          key={s.id}
          style={{ background: s.avatar_color }}
          onClick={async () => {
            await vote({ data: { swimmerId: s.id, week } });
            router.invalidate();
          }}
        >
          {s.name}: {points.get(s.id) ?? 0}
        </button>
      ))}
    </main>
  );
}
