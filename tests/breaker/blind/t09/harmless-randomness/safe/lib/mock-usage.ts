export function mockUsage(days: number) {
  return Array.from({ length: days }, (_, day) => ({
    day,
    tokensUsed: Math.floor(Math.random() * 50000),
    sessions: Math.floor(Math.random() * 400),
  }));
}
