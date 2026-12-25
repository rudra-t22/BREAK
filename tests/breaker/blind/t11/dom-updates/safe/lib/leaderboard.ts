type Player = { username: string; score: number };

export function renderLeaderboard(table: HTMLTableSectionElement, players: Player[]) {
  table.innerHTML = "";
  for (const player of players) {
    const row = table.insertRow();
    row.insertCell().textContent = player.username;
    row.insertCell().textContent = String(player.score);
  }
}

export function renderPlayerCount(el: HTMLElement, players: Player[]) {
  el.innerHTML = `<b>${players.length}</b> players`;
}
