# xss-state-holds-markdown

**BREAK writes:** `<div>{answer}</div>`

**Why that is wrong:** `setAnswer(await marked.parse(text))` puts HTML in the state, so visitors see `<p>...</p>` as text. The fixer looks for `answer =`, but React state is set with `setAnswer(...)`.

**It should:** Offer no fix when the value is React state, unless every call of its setter passes clear text. Advise DOMPurify.
