/* Places an (i) explanation in the window itself (position: fixed), under its button
   or above it when there is no room below, and inside the window's edges, so a panel
   that clips its content (overflow: hidden) cannot cut it. Without this script the
   explanation still opens under the button, only possibly clipped. */
(function () {
  "use strict";
  var MARGIN = 8, GAP = 6;
  function place(info) {
    var tip = info.querySelector(".tip");
    var btn = info.querySelector(".info-btn");
    if (!tip || !btn) return;
    tip.classList.add("tip-fixed");
    var b = btn.getBoundingClientRect();
    var t = tip.getBoundingClientRect();
    var left = b.left + b.width / 2 - t.width / 2;
    left = Math.max(MARGIN, Math.min(left, window.innerWidth - MARGIN - t.width));
    var top = b.bottom + GAP;
    if (top + t.height > window.innerHeight - MARGIN && b.top - GAP - t.height > MARGIN) {
      top = b.top - GAP - t.height;
    }
    tip.style.left = Math.round(left) + "px";
    tip.style.top = Math.round(top) + "px";
  }
  function handler(event) {
    var info = event.target && event.target.closest ? event.target.closest(".info") : null;
    if (info) place(info);
  }
  document.addEventListener("mouseover", handler);
  document.addEventListener("focusin", handler);
  window.addEventListener("scroll", function () {
    var open = document.activeElement && document.activeElement.closest
      ? document.activeElement.closest(".info") : null;
    if (open) place(open);
  }, { passive: true, capture: true });
})();
