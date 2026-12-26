# dom-rich-text-editor

**BREAK writes:** `ref.current.textContent = value`

**Why that is wrong:** The editor saves its `innerHTML`, so `value` is HTML. Loading `<b>Hi</b>` now shows the tags, and the next edit saves `&lt;b&gt;`, which damages the stored text.

**It should:** Offer no fix when the file also reads `innerHTML` or uses `contentEditable`.
