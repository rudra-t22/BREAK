import { sql } from "../../shared/database.js";
import { HttpProblem } from "../../shared/http.js";

export async function borrowTool(neighbour, form) {
  const toolId = Number(form.toolId) || 0;
  const days = Number(form.days);
  if (!Number.isInteger(days)) throw new HttpProblem(400, "How many days?");

  return sql.transaction(async (trx) => {
    const tool = await trx("tools").where({ id: toolId, available: true }).forUpdate().first();
    if (!tool) throw new HttpProblem(409, "That tool is out");

    const fee = tool.daily_fee_cents * days;
    const deposit = Number(form.depositCents);
    const total = fee + deposit;

    const paid = await trx("neighbours").where({ id: neighbour.id }).andWhere("balance_cents", ">=", total).decrement("balance_cents", total);
    if (!paid) throw new HttpProblem(402, "Top up your balance first");

    await trx("tools").where({ id: tool.id }).update({ available: false });
    const [loan] = await trx("loans")
      .insert({ tool_id: tool.id, neighbour_id: neighbour.id, days, charged_cents: total })
      .returning("*");
    return loan;
  });
}

export async function giveBack(neighbour, loanId) {
  await sql.transaction(async (trx) => {
    const loan = await trx("loans")
      .where({ id: loanId, neighbour_id: neighbour.id })
      .whereNull("returned_at")
      .forUpdate()
      .first();
    if (!loan) throw new HttpProblem(404, "No open loan");
    const tool = await trx("tools").where({ id: loan.tool_id }).first();
    await trx("loans").where({ id: loan.id }).update({ returned_at: trx.fn.now() });
    await trx("tools").where({ id: tool.id }).update({ available: true });
    const refund = loan.charged_cents - tool.daily_fee_cents * loan.days;
    await trx("neighbours").where({ id: neighbour.id }).increment("balance_cents", refund);
  });
}
