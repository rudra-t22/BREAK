# dom-decode-entities

**BREAK writes:** `el.textContent = text`

**Why that is wrong:** A textarea decodes `&amp;` only when its innerHTML is set. After the fix the function returns its input unchanged. The old code was safe: a textarea holds only text.

**It should:** Report nothing for an element made with `createElement("textarea")`, and offer no fix.
