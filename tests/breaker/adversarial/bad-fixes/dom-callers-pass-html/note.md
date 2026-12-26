# dom-callers-pass-html

**BREAK writes:** `box.textContent = message`

**Why that is wrong:** A call in the same file passes a link, so visitors see `<a href=...>` as text and the link is gone.

**It should:** Offer no fix when the value is a function parameter, unless every caller is known to pass plain text.
