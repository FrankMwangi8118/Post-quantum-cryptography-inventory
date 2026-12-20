// The page is complete without this: it only adds filtering and sorting.
(() => {
  const table = document.getElementById("findings");
  if (!table) return;
  const body = table.tBodies[0];
  const rows = [...body.rows].map((el) => ({ el, level: el.dataset.level, text: el.textContent.toLowerCase() }));
  const search = document.getElementById("search");
  const shown = document.getElementById("shown");
  const levels = [...document.querySelectorAll(".level")];
  const active = levels.filter((b) => !b.disabled);

  const update = () => {
    const on = new Set(active.filter((b) => b.getAttribute("aria-pressed") === "true").map((b) => b.dataset.level));
    const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
    let n = 0;
    for (const r of rows) {
      const match = on.has(r.level) && words.every((w) => r.text.includes(w));
      r.el.hidden = !match;
      if (match) n++;
    }
    shown.textContent = n === rows.length ? `${n} shown` : `${n} of ${rows.length} shown`;
  };

  for (const b of active) {
    b.addEventListener("click", () => {
      b.setAttribute("aria-pressed", String(b.getAttribute("aria-pressed") !== "true"));
      update();
    });
  }
  search.addEventListener("input", update);

  const collator = new Intl.Collator(undefined, { numeric: true });
  for (const th of table.querySelectorAll("th[data-sort]")) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = th.textContent;
    th.replaceChildren(button);
    const original = rows.slice(); // worst first, which a score alone doesn't give
    button.addEventListener("click", () => {
      const descending = th.getAttribute("aria-sort") === "ascending" || (!th.hasAttribute("aria-sort") && th.dataset.sort === "number");
      for (const other of table.querySelectorAll("th[aria-sort]")) other.removeAttribute("aria-sort");
      th.setAttribute("aria-sort", descending ? "descending" : "ascending");
      let sorted;
      if (th.dataset.sort === "number") {
        sorted = descending ? original : original.slice().reverse();
      } else {
        const i = th.cellIndex;
        sorted = original.slice().sort((a, b) => collator.compare(a.el.cells[i].textContent, b.el.cells[i].textContent));
        if (descending) sorted.reverse();
      }
      body.append(...sorted.map((r) => r.el));
    });
  }

  // Info findings need no action, so they start hidden unless that's all there is.
  const info = active.find((b) => b.dataset.level === "info");
  if (info && active.length > 1) info.setAttribute("aria-pressed", "false");
  document.querySelector(".tools").hidden = false;
  update();
})();
