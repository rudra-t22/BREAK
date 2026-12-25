# dom-template-element

**BREAK writes:** `t.textContent = source`

**Why that is wrong:** `t.content` stays empty, so the function returns null and the caller breaks. The fixer refuses templates by the variable's name, and here the name is `t`.

**It should:** Look at the `createElement(...)` argument, not only at the variable's name.
