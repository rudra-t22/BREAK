# xss-prose-class

**BREAK writes:** `<div className="prose">{product.details}</div>`

**Why that is wrong:** The column holds HTML from a rich text editor, so visitors see the tags. The bug is real, but the right fix is a sanitizer. The `prose` class is Tailwind's style for HTML content, so the code itself says that this is HTML.

**It should:** Offer no fix when the element has a `prose` class. Advise DOMPurify.
