type Player = { username: string; score: number };

export function renderLeaderboard(table: HTMLTableSectionElement, players: Player[]) {
  table.innerHTML = players
    .map((p, i) => `<tr><td>${i + 1}</td><td>${p.username}</td><td>${p.score}</td></tr>`)
    .join("");
}

export function renderWinner(el: HTMLElement, winner: Player) {
  el.outerHTML = `<h2 id="winner">${winner.username} wins!</h2>`;
}
