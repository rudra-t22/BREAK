const list = document.querySelector('#shows');
const shows = await (await fetch('/api/shows')).json();

for (const show of shows) {
  const card = document.createElement('section');
  // random pastel so every visit looks a little different
  card.style.background = `hsl(${Math.floor(Math.random() * 360)} 70% 90%)`;
  const title = document.createElement('h2');
  title.textContent = `${show.artist} at ${show.venue}`;
  const buy = document.createElement('button');
  buy.textContent = `Buy for €${(show.priceCents / 100).toFixed(2)}`;
  buy.onclick = async () => {
    const res = await fetch('/api/checkout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ showId: show.id, quantity: 1, unitPrice: show.priceCents / 100 }),
    });
    if (res.ok) location.href = (await res.json()).url;
    else alert('Please log in first');
  };
  card.append(title, buy);
  list.append(card);
}
