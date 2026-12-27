// Moves through the slides: swipe (native scrolling), a tap on either side, arrow keys, or the buttons.
// Tells the edition's art.js which slide is showing with a "wrapped:show" event.
(function () {
  "use strict";
  var story = document.getElementById("story");
  var slides = Array.prototype.slice.call(story.querySelectorAll(".slide"));
  var bulbs = document.querySelectorAll(".strand li");
  var back = document.getElementById("back"), next = document.getElementById("next");
  var still = matchMedia("(prefers-reduced-motion: reduce)");
  var current = -1;

  function show(i) {
    if (i === current) return;
    current = i;
    bulbs.forEach(function (b, n) { b.classList.toggle("lit", n <= i); });
    back.hidden = i === 0;
    next.hidden = i === slides.length - 1;
    document.body.dataset.slide = slides[i].className.replace("slide", "").trim();
    // Slides off screen must not take the keyboard focus.
    slides.forEach(function (s, n) { s.inert = n !== i; });
    slides[i].dispatchEvent(new CustomEvent("wrapped:show", { bubbles: true }));
  }

  function go(i) {
    i = Math.max(0, Math.min(slides.length - 1, i));
    story.scrollTo({ left: i * story.clientWidth, behavior: still.matches ? "auto" : "smooth" });
  }

  var target = 0, settle;
  function step(by) { target = Math.max(0, Math.min(slides.length - 1, target + by)); go(target); }
  back.addEventListener("click", function () { step(-1); });
  next.addEventListener("click", function () { step(1); });
  // The right side of a slide goes on and the left third goes back, except on things that take their own taps.
  story.addEventListener("click", function (e) {
    if (e.target.closest("a, button, [data-own-tap]") || String(getSelection())) return;
    step(e.clientX < innerWidth / 3 ? -1 : 1);
  });
  document.addEventListener("keydown", function (e) {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === "ArrowRight" || e.key === "PageDown") { e.preventDefault(); step(1); }
    else if (e.key === "ArrowLeft" || e.key === "PageUp") { e.preventDefault(); step(-1); }
    else if (e.key === "Home") { target = 0; go(0); }
    else if (e.key === "End") { target = slides.length - 1; go(target); }
  });

  story.addEventListener("scroll", function () {
    var i = Math.round(story.scrollLeft / story.clientWidth);
    show(i);
    clearTimeout(settle);
    settle = setTimeout(function () { target = i; }, 120);
  }, { passive: true });
  // Turning a phone keeps you on the same slide.
  new ResizeObserver(function () { if (current > 0) story.scrollLeft = current * story.clientWidth; }).observe(story);

  // Start once every deferred script (the edition's art) has run.
  document.addEventListener("DOMContentLoaded", function () { show(0); });
})();
