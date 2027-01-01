const clean = (s) => s.replace(/[<>&"']/g, (ch) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#39;" })[ch]);
export async function render(entries) {
  const items = entries.map((entry) => {
    const who = clean(entry.author);
    return `<p><b>${who}</b>: ${clean(entry.message)}</p>`;
  });
  document.getElementById("book").innerHTML = items.join("\n");
}
