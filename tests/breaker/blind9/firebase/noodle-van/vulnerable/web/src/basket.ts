export interface Line {
  dishId: string;
  name: string;
  priceCents: number;
  qty: number;
}

const lines = new Map<string, Line>();

export function addDish(dish: Omit<Line, "qty">) {
  const current = lines.get(dish.dishId);
  lines.set(dish.dishId, { ...dish, qty: Math.min((current?.qty ?? 0) + 1, 10) });
}

export const basketLines = () => [...lines.values()];
