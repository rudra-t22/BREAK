import { limitToLast, onValue, orderByChild, query, ref } from 'firebase/database';
import { askForHint } from './barkeeper';
import { database, ready, redeemVoucher, writeQuestions } from './firebase';

const $ = <T extends HTMLElement>(selector: string) => document.querySelector<T>(selector)!;

const escapeHtml = (value: unknown) =>
  String(value).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const field = (form: HTMLFormElement, name: string) => String(new FormData(form).get(name) ?? '');

ready.catch(() => alert('We could not sign you in, please reload'));

onValue(query(ref(database, 'scoreboard'), orderByChild('points'), limitToLast(10)), (snap) => {
  const rows: string[] = [];
  snap.forEach((row) => {
    const { nickname, points } = row.val();
    rows.unshift(`<li><b>${escapeHtml(nickname)}</b> ${escapeHtml(points)}</li>`);
  });
  $('#scores').innerHTML = rows.join('');
});

$<HTMLFormElement>('#voucher').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const { data } = await redeemVoucher({ code: field(e.target as HTMLFormElement, 'code') });
    alert(`You got ${data.chips} chips!`);
  } catch (err) {
    alert((err as Error).message);
  }
});

let current = 'Which planet has the most moons?';

$<HTMLFormElement>('#round').addEventListener('submit', async (e) => {
  e.preventDefault();
  const { data } = await writeQuestions({ topic: field(e.target as HTMLFormElement, 'topic') });
  current = data.questions[0] ?? current;
  $('#questions').replaceChildren(
    ...data.questions.map((q) => {
      const li = document.createElement('li');
      li.textContent = q;
      return li;
    }),
  );
});

$('#hint').addEventListener('click', async () => {
  $('#answer').textContent = await askForHint(current);
});
