# xss-highlighted-lines

**BREAK writes:** `<code ...>{line}</code>`

**Why that is wrong:** Each line is HTML from highlight.js, which already escapes the source. Visitors now see `<span class="hljs-keyword">` instead of coloured code.

**It should:** Offer no fix for a function parameter such as a `.map()` item, unless the list is known to hold plain text.
