export interface Submission {
  learner_id: string;
  lesson_id: string;
  score: number | null;
}

export interface Standing {
  learnerId: string;
  marked: number;
  pending: number;
  average: number | null;
}

export function standings(rows: Submission[]): Standing[] {
  const byLearner = new Map<string, Submission[]>();
  for (const row of rows) {
    const list = byLearner.get(row.learner_id) ?? [];
    list.push(row);
    byLearner.set(row.learner_id, list);
  }

  return [...byLearner.entries()].map(([learnerId, list]) => {
    const scores = list.map((s) => s.score).filter((s): s is number => s !== null);
    const total = scores.reduce((sum, s) => sum + s, 0);
    return {
      learnerId,
      marked: scores.length,
      pending: list.length - scores.length,
      average: scores.length ? Math.round((total / scores.length) * 10) / 10 : null,
    };
  });
}

export function rank(list: Standing[]): Standing[] {
  return [...list].sort((a, b) => (b.average ?? -1) - (a.average ?? -1));
}
