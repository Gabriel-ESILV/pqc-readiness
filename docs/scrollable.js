/* scrollable.js — an area that scrolls sideways (a table or a command on a phone) or downwards (a long list) must be
 * reachable with the keyboard: it takes a tab stop and the name of its section, and loses them when it no longer scrolls. */
(() => {
  "use strict";
  const AREAS = ".table-wrap, .dtable, pre, #obsList", AUTO = /auto|scroll/;
  const title = (w) => { const h = [...document.querySelectorAll("h2, h3, h4")].filter((x) => x.compareDocumentPosition(w) & Node.DOCUMENT_POSITION_FOLLOWING).pop(); return h ? h.textContent.trim() : ""; };
  function update(w) {
    const s = getComputedStyle(w), scrolls = (AUTO.test(s.overflowX) && w.scrollWidth > w.clientWidth + 1) || (AUTO.test(s.overflowY) && w.scrollHeight > w.clientHeight + 1);
    if (scrolls && !w.hasAttribute("tabindex")) {
      w.tabIndex = 0; w.dataset.scrolls = "";
      if (!w.matches("ul, ol") && !w.hasAttribute("role")) w.setAttribute("role", "group");
      if (!w.hasAttribute("aria-label")) w.setAttribute("aria-label", title(w));
    } else if (!scrolls && "scrolls" in w.dataset) {
      delete w.dataset.scrolls;
      ["tabindex", "aria-label"].forEach((a) => w.removeAttribute(a));
      if (w.getAttribute("role") === "group") w.removeAttribute("role");
    }
  }
  const sizes = new ResizeObserver((es) => es.forEach((e) => update(e.target)));
  const content = new MutationObserver((ms) => new Set(ms.map((m) => m.target.closest(AREAS))).forEach((w) => w && update(w)));
  const watch = (w) => { sizes.observe(w); content.observe(w, { childList: true, subtree: true }); };
  document.querySelectorAll(AREAS).forEach(watch);
  window.watchScroll = watch;                          // for an area made later: the tables of the project scan
})();
