// Runs in <head> (blocking, tiny) so the saved theme applies before first paint.
// External file, not inline: the CSP forbids inline scripts.
(function () {
  "use strict";
  var root = document.documentElement;
  var saved = null;
  try {
    saved = window.localStorage.getItem("theme");
  } catch (e) {
    // Storage blocked (private mode, policy): fall back to page default or OS preference.
  }
  var pageDefault = root.getAttribute("data-default-theme");
  var prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  var fallback =
    pageDefault === "light" || pageDefault === "dark"
      ? pageDefault
      : prefersDark
        ? "dark"
        : "light";
  var theme = saved === "light" || saved === "dark" ? saved : fallback;
  root.setAttribute("data-theme", theme);
})();
