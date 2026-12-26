export const PLANS = {
  starter: { name: "Starter", amount: 900 },
  pro: { name: "Pro", amount: 2900 },
  team: { name: "Team", amount: 9900 },
} as const;

export type PlanId = keyof typeof PLANS;
