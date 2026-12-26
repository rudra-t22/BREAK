type Question = { id: string; prompt: string; countryCode: string };

export function shuffle(questions: Question[]): Question[] {
  const copy = [...questions];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

export function pickCountryCode(questions: Question[]) {
  const countryCode = questions[Math.floor(Math.random() * questions.length)].countryCode;
  return countryCode;
}
