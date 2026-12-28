const recipesBox = document.getElementById('recipes');
const answerBox = document.getElementById('answer');

async function loadRecipes() {
  const res = await fetch('/api/recipes');
  const recipes = await res.json();
  recipesBox.innerHTML = '';
  recipes.forEach((recipe) => {
    const card = document.createElement('div');
    card.className = 'card';
    const title = document.createElement('h3');
    title.textContent = `${recipe.featured ? '⭐ ' : ''}${recipe.title}`;
    const author = document.createElement('p');
    author.textContent = `by ${recipe.author ? recipe.author.name : 'someone'}`;
    const steps = document.createElement('pre');
    steps.textContent = recipe.steps;
    card.append(title, author, steps);
    recipesBox.appendChild(card);
  });
}

document.getElementById('ask').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  answerBox.textContent = 'Thinking...';
  const res = await fetch('/api/coach', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${sessionStorage.getItem('token')}`,
    },
    body: JSON.stringify({ pantry: form.get('pantry'), question: form.get('question') }),
  });
  const data = await res.json();
  answerBox.textContent = data.answer || data.message;
});

loadRecipes();
