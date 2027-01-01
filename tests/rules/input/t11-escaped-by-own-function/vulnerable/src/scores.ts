const escapeHtml = (value: unknown) =>
  String(value).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export function showScores(list: HTMLElement, scores: Row[]) {
  const rows: string[] = [];
  for (const score of scores) {
    rows.push(`<li>${escapeHtml(score.nickname)}</li>`);
    rows.push(`<li>${score.comment}</li>`);
  }
  list.innerHTML = rows.join("");
}
