# dom-strip-tags

**BREAK writes:** `div.textContent = input`

**Why that is wrong:** The function now returns its input with all tags still in it. A caller that relied on it to remove tags no longer gets that. The finding itself is right: `<img onerror>` runs even in an element that is not on the page.

**It should:** Offer no fix when the element is read again (`textContent`, `innerText`, `value`, `content`). Advise `new DOMParser().parseFromString(input, "text/html").body.textContent`.
