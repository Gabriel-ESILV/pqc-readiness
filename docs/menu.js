/* menu.js — the menu of the page. The chapter being read is marked in it; on a screen too narrow for its ten entries, it folds behind a button that says where you are.
 * Without this file the entries stay on one line, which scrolls sideways. */
(() => {
  "use strict";
  const nav = document.querySelector("nav.top"), button = nav.querySelector(".menu"), here = button.querySelector("span"), links = [...nav.querySelectorAll("li a")], start = here.textContent;
  const open = (yes) => { nav.classList.toggle("open", yes); button.setAttribute("aria-expanded", yes); };
  nav.classList.add("folds");
  button.addEventListener("click", () => open(!nav.classList.contains("open")));
  links.forEach((a) => a.addEventListener("click", () => open(false)));
  document.addEventListener("pointerdown", (e) => { if (!nav.contains(e.target)) open(false); });
  nav.addEventListener("focusout", (e) => { if (e.relatedTarget && !nav.contains(e.relatedTarget)) open(false); });
  nav.addEventListener("keydown", (e) => { if (e.key === "Escape" && nav.classList.contains("open")) { open(false); button.focus(); } });
  const reading = new IntersectionObserver((entries) => entries.filter((e) => e.isIntersecting).forEach((e) => {
    const now = links.find((a) => a.getAttribute("href") === `#${e.target.id}`);
    links.forEach((a) => a.setAttribute("aria-current", a === now));
    here.textContent = now ? now.textContent : start;
  }), { rootMargin: "-45% 0px -50% 0px" });
  document.querySelectorAll("header, section.chapter").forEach((s) => reading.observe(s));
})();
