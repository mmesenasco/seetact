// The side menu folds to its icons (UI review, December 2026). The choice stays in this
// browser only; where storage is unavailable or throws, the menu simply stays open.
// Loaded in <head> without defer, so a folded menu does not flash open on each page.
(function () {
  "use strict";
  var KEY = "seetact.sidebar";
  var root = document.documentElement;
  try {
    if (window.localStorage.getItem(KEY) === "folded") root.setAttribute("data-sidebar", "folded");
  } catch (e) { /* no storage: open */ }

  // Where the menu scrolls, the page you are on is in sight.
  function reveal() {
    var nav = document.querySelector(".sidebar-nav");
    var here = nav && nav.querySelector('.nav-group a[aria-current="page"]');
    if (!here || nav.scrollHeight <= nav.clientHeight) return;
    var below = here.getBoundingClientRect().bottom - nav.getBoundingClientRect().bottom;
    if (below > 0) nav.scrollTop += below + 12;
  }

  function bind() {
    reveal();
    var button = document.getElementById("sidebar-fold");
    if (!button) return;
    function show() {
      var folded = root.getAttribute("data-sidebar") === "folded";
      var label = folded ? button.getAttribute("data-open") : button.getAttribute("data-fold");
      button.setAttribute("aria-expanded", folded ? "false" : "true");
      button.setAttribute("aria-label", label);
      button.setAttribute("title", label);
    }
    button.addEventListener("click", function () {
      var folded = root.getAttribute("data-sidebar") !== "folded";
      if (folded) root.setAttribute("data-sidebar", "folded");
      else root.removeAttribute("data-sidebar");
      try {
        if (folded) window.localStorage.setItem(KEY, "folded");
        else window.localStorage.removeItem(KEY);
      } catch (e) { /* not remembered, still folded for this page */ }
      show();
    });
    show();
    button.hidden = false;
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", bind);
  else bind();
})();
