import { createServerFn } from "@tanstack/react-start";
import { Order, Yarn } from "../lib/models";

export const buyYarn = createServerFn({ method: "POST" })
  .validator((d: { yarnId: string; balls: number }) => {
    if (!(d.balls >= 1)) throw new Error("At least one ball");
    return d;
  })
  .handler(async ({ data }) => {
    const yarn = await Yarn.findById(data.yarnId);
    const total = yarn.price * data.balls;
    yarn.stock -= data.balls;
    await yarn.save();
    return { total };
  });

export const buyAll = createServerFn({ method: "POST" })
  .validator((d: { lines: { yarnId: string; balls: number }[] }) => d)
  .handler(async ({ data }) => {
    let total = 0;
    for (const line of data.lines) {
      if (!Number.isInteger(line.balls) || line.balls < 1) throw new Error("At least one ball");
      const yarn = await Yarn.findById(line.yarnId);
      total += yarn.price * line.balls;
    }
    const order = new Order({ total, lines: data.lines });
    await order.save();
    return order.id;
  });
