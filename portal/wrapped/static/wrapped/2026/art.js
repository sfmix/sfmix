// 2026's pictures. All of them are lights on a dark board: the horse, the numbers,
// the bridge's cables, the week and the card.
(function () {
  "use strict";
  var still = matchMedia("(prefers-reduced-motion: reduce)");
  var INK = { night: "#20186b", light: "#ffb81c", dim: "#3a319a", candle: "#fff6df", fire: "#ff6a3d", horse: "#ffdc7a" };

  // 5x7 letters for the number board, one string of rows per letter.
  var FONT = {
    "0": "01110 10001 10011 10101 11001 10001 01110", "1": "00100 01100 00100 00100 00100 00100 01110",
    "2": "01110 10001 00001 00110 01000 10000 11111", "3": "11110 00001 00001 01110 00001 00001 11110",
    "4": "00010 00110 01010 10010 11111 00010 00010", "5": "11111 10000 11110 00001 00001 10001 01110",
    "6": "00110 01000 10000 11110 10001 10001 01110", "7": "11111 00001 00010 00100 01000 01000 01000",
    "8": "01110 10001 10001 01110 10001 10001 01110", "9": "01110 10001 10001 01111 00001 00010 01100",
    ".": "0 0 0 0 0 0 1", " ": "00 00 00 00 00 00 00",
    "B": "11110 10001 10001 11110 10001 10001 11110", "E": "11111 10000 10000 11110 10000 10000 11111",
    "G": "01110 10001 10000 10111 10001 10001 01110", "K": "10001 10010 10100 11000 10100 10010 10001",
    "M": "10001 11011 10101 10101 10001 10001 10001", "P": "11110 10001 10001 11110 10000 10000 10000",
    "T": "11111 00100 00100 00100 00100 00100 00100", "b": "10000 10000 11110 10001 10001 10001 11110",
    "p": "00000 00000 11110 10001 11110 10000 10000", "s": "00000 00000 01111 10000 01110 00001 11110",
    "y": "00000 00000 10001 10001 01111 00001 01110", "t": "01000 01000 11100 01000 01000 01001 00110",
    "e": "00000 00000 01110 10001 11111 10000 01110"
  };

  // Sizes a canvas to its box, sharp on any screen; returns {c, w, h} in CSS pixels.
  function fit(canvas) {
    var r = Math.min(window.devicePixelRatio || 1, 3), w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width = Math.round(w * r); canvas.height = Math.round(h * r);
    var c = canvas.getContext("2d");
    c.setTransform(r, 0, 0, r, 0, 0);
    return { c: c, w: w, h: h };
  }
  function dot(c, x, y, r) { c.moveTo(x + r, y); c.arc(x, y, r, 0, 7); }
  function colors(el) {
    var s = getComputedStyle(el);
    return { light: s.getPropertyValue("--light").trim(), dim: s.getPropertyValue("--dim").trim(), ink: s.color };
  }

  function lettering(text) {
    var cols = [];
    text.split("").forEach(function (ch, n) {
      var rows = (FONT[ch] || FONT[" "]).split(" ");
      if (n) cols.push([]);
      for (var x = 0; x < rows[0].length; x++) cols.push(rows.map(function (r) { return r[x] === "1"; }));
    });
    return cols;
  }
  function drawBoard(canvas, part) {
    var cols = lettering(canvas.dataset.text), k = colors(canvas);
    // The board is as wide as its text, so a phone gets the largest lights that fit.
    canvas.style.aspectRatio = (cols.length + 2) + " / 9";
    canvas.style.maxWidth = (cols.length + 2) * 18 + "px";
    var g = fit(canvas), p = g.w / (cols.length + 2);
    [[k.dim, false], [k.light, true]].forEach(function (pass) {
      g.c.beginPath(); g.c.fillStyle = pass[0];
      for (var x = -1; x <= cols.length; x++) for (var y = -1; y <= 7; y++) {
        var on = !!(cols[x] && cols[x][y]) && x <= part * cols.length;
        if (on === pass[1]) dot(g.c, (x + 1.5) * p, (y + 1.5) * p, p * (on ? 0.44 : 0.3));
      }
      g.c.fill();
    });
  }

  function bits(row, w) {
    var s = row.split("").map(function (d) { return ("000" + parseInt(d, 16).toString(2)).slice(-4); }).join("");
    return s.slice(-w);
  }
  var held = still.matches;  // one switch for every horse
  var horse;  // a promise of {w, h, frames: [[[x, y], ...]]}
  function loadHorse(url) {
    horse = horse || fetch(url).then(function (r) { return r.json(); }).then(function (d) {
      return { w: d.w, h: d.h, frames: d.frames.map(function (f) {
        var on = [];
        f.forEach(function (row, y) { bits(row, d.w).split("").forEach(function (b, x) { if (b === "1") on.push([x, y]); }); });
        return on;
      }) };
    });
    return horse;
  }
  // The fire horse. Flames are lights on the same grid: every light of the horse is a source, and
  // each step the heat rises a row, blows back a little, and cools. The grid has room for them.
  var ROOM = { left: 20, top: 10, right: 2 }, FLAMES = [[0.1, "#7d1b56"], [0.22, "#c9261f"], [0.38, "#ff4a1c"], [0.6, "#ff8c1f"]];
  function fire(d) {
    var w = d.w + ROOM.left + ROOM.right, h = d.h + ROOM.top, heat = new Float32Array(w * h);
    return {
      w: w,
      step: function (frame) {
        for (var y = 0; y < h; y++) for (var x = 0; x < w; x++) {
          var from = x + Math.floor(Math.random() * 3);
          heat[y * w + x] = y + 1 < h && from < w ? Math.max(0, heat[(y + 1) * w + from] - Math.random() * 0.14) : 0;
        }
        d.frames[frame % d.frames.length].forEach(function (q) {
          var rider = q[1] < 15 && q[0] < 50;
          if (!rider) heat[(q[1] + ROOM.top) * w + q[0] + ROOM.left] = 0.7 + Math.random() * 0.3;
        });
      },
      draw: function (c, frame, x0, y0, p) {
        FLAMES.forEach(function (f, i) {
          var below = i + 1 < FLAMES.length ? FLAMES[i + 1][0] : 2;
          c.beginPath(); c.fillStyle = f[1];
          for (var n = 0; n < heat.length; n++) if (heat[n] >= f[0] && heat[n] < below)
            dot(c, x0 + (n % w + 0.5) * p, y0 + (Math.floor(n / w) + 0.5) * p, p * (0.32 + 0.05 * i));
          c.fill();
        });
        c.beginPath(); c.fillStyle = INK.horse;
        d.frames[frame % d.frames.length].forEach(function (q) { dot(c, x0 + (q[0] + ROOM.left + 0.5) * p, y0 + (q[1] + ROOM.top + 0.5) * p, p * 0.44); });
        c.fill();
      }
    };
  }
  // A fire that is already burning, for the first picture and the card.
  function lit(d, frame) {
    var f = fire(d);
    for (var i = 30; i >= 0; i--) f.step(frame + d.frames.length * 30 - i);
    return f;
  }

  // The day axis is the deck; the main cable hangs over it between two towers.
  function cableHeight(t) {
    var span = t < 0.2 ? (0.2 - t) / 0.2 : t > 0.8 ? (t - 0.8) / 0.2 : null;
    if (span !== null) return 1 - 0.75 * Math.sin(span * Math.PI / 2);
    var u = (t - 0.5) / 0.3;
    return 0.3 + 0.7 * u * u;
  }
  function drawBridge(canvas, days, part, picked) {
    var g = fit(canvas), c = g.c, k = colors(canvas), pad = 14, top = 12, deck = g.h - 26, room = deck - top;
    var step = (g.w - 2 * pad) / days.length, most = Math.max.apply(null, days.map(function (d) { return d[1]; }));
    var gap = Math.max(3.2, Math.min(6, step));
    function at(i) { return pad + (i + 0.5) * step; }
    c.strokeStyle = k.ink; c.lineWidth = 2; c.beginPath();
    for (var i = 0; i <= 100; i++) {
      var x = pad + i / 100 * (g.w - 2 * pad), y = deck - cableHeight(i / 100) * room;
      if (i) c.lineTo(x, y); else c.moveTo(x, y);
    }
    c.stroke();
    c.lineWidth = 5; c.beginPath();
    [0.2, 0.8].forEach(function (t) { var x = pad + t * (g.w - 2 * pad); c.moveTo(x, top - 8); c.lineTo(x, g.h - 4); });
    c.moveTo(0, deck + 5); c.lineTo(g.w, deck + 5); c.stroke();
    // Cable length is only the bridge's shape. Traffic is the glow: quiet days dim, busy days bright.
    var least = Math.min.apply(null, days.map(function (d) { return d[1]; }));
    days.forEach(function (d, i) {
      var tall = cableHeight((i + 0.5) / days.length) * room - 6, n = Math.max(1, Math.floor(tall / gap));
      var on = i <= part * days.length, glow = (d[1] - least) / (most - least || 1);
      c.beginPath(); c.fillStyle = i === picked ? k.ink : on ? mix(k.dim, k.light, glow) : k.dim;
      for (var j = 0; j < n; j++) dot(c, at(i), deck - 3 - j * gap, i === picked ? gap * 0.55 : Math.min(step * 0.46, gap * 0.42));
      c.fill();
    });
    c.fillStyle = k.ink; c.font = "500 12px Inter, sans-serif"; c.textBaseline = "alphabetic";
    c.textAlign = "left"; c.fillText(shortDay(days[0][0]), pad, g.h - 3);
    c.textAlign = "right"; c.fillText(shortDay(days[days.length - 1][0]), g.w - pad, g.h - 3);
  }
  function mix(from, to, share) {
    function part(hex, i) { return parseInt(hex.slice(1 + 2 * i, 3 + 2 * i), 16); }
    return "rgb(" + [0, 1, 2].map(function (i) { return Math.round(part(from, i) + (part(to, i) - part(from, i)) * share); }) + ")";
  }
  function localDay(iso) { var p = iso.split("-"); return new Date(+p[0], p[1] - 1, +p[2]); }
  function shortDay(iso) { return localDay(iso).toLocaleDateString("en-US", { month: "short", day: "numeric" }); }
  function rate(v) {
    var u = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"], i = 0;
    while (v >= 999.5 && i < 4) { v /= 1000; i++; }
    return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + " " + u[i];
  }

  function drawWeek(canvas, week, part) {
    var g = fit(canvas), c = g.c, k = colors(canvas), p = g.w / 27, most = 0, least = Infinity;
    week.forEach(function (r) { r.forEach(function (v) { most = Math.max(most, v); if (v) least = Math.min(least, v); }); });
    c.font = "500 " + Math.max(10, Math.min(14, p * 0.62)) + "px Inter, sans-serif"; c.textBaseline = "middle";
    week.forEach(function (row, d) {
      c.fillStyle = k.ink; c.textAlign = "left"; c.fillText(["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][d], 0, (d + 0.5) * p);
      row.forEach(function (v, h) {
        var x = (h + 3.5) * p, y = (d + 0.5) * p, s = v ? (v - least) / (most - least || 1) : 0;
        c.beginPath(); c.fillStyle = k.dim; dot(c, x, y, p * 0.4); c.fill();
        if (h > part * 24 || !v) return;
        c.beginPath(); c.fillStyle = k.light; dot(c, x, y, p * (0.1 + 0.33 * s)); c.fill();
      });
    });
    c.fillStyle = k.ink; c.textAlign = "center";
    [[0, "12am"], [6, "6am"], [12, "noon"], [18, "6pm"]].forEach(function (q) { c.fillText(q[1], (q[0] + 3.5) * p, 7.55 * p); });
  }

  // The card is drawn once at 1080x1350, for the screen and for saving.
  function wrap(c, text, width) {
    var lines = [], line = "";
    text.split(/\s+/).forEach(function (w) {
      if (line && c.measureText(line + " " + w).width > width) { lines.push(line); line = w; } else line = line ? line + " " + w : w;
    });
    return lines.concat(line);
  }
  // A picture, or null: a card without a logo is still a card.
  function picture(src) {
    if (!src) return null;
    var img = new Image();
    img.src = src;
    return img.decode().then(function () { return img; }, function () { return null; });
  }
  function drawCard(canvas, art, d, logo, mark) {
    var c = canvas.getContext("2d"), W = canvas.width = 1080, H = canvas.height = 1350, size = 84, lines;
    c.fillStyle = INK.night; c.fillRect(0, 0, W, H);
    c.beginPath(); c.fillStyle = INK.dim;
    for (var x = 30; x < W; x += 34) { dot(c, x, 30, 8); dot(c, x, H - 30, 8); }
    for (var y = 64; y < H - 40; y += 34) { dot(c, 30, y, 8); dot(c, W - 30, y, 8); }
    c.fill();
    lit(d, 9).draw(c, 9, 130, 94, 8.6);
    if (mark) c.drawImage(mark, 76, 66, 420, 420 * 430 / 1320);
    c.textAlign = "left"; c.textBaseline = "alphabetic"; c.fillStyle = INK.candle;
    do { c.font = size + "px Shrikhand"; lines = wrap(c, art.name, 920); size -= 6; }
    while (size > 40 && (lines.length > 2 || lines.some(function (l) { return c.measureText(l).width > 920; })));
    y = 640;
    var gap = lines.length > 1 ? 88 : 102;
    lines.slice(0, 2).forEach(function (l) { c.fillText(l, 80, y, 920); y += size * 1.25; });
    c.fillStyle = INK.light; c.font = "600 40px Inter"; c.fillText(art.type || "AS" + art.asn, 80, y); y += 20;
    art.rows.forEach(function (r) {
      y += gap; c.fillStyle = INK.candle; c.font = "72px Shrikhand"; c.fillText(r[0], 80, y, 410);
      c.font = "500 34px Inter"; c.fillText(r[1], 520, y - 6, 480);
    });
    if (logo) {  // bottom right, on its tile when it needs one
      var pad = art.logo.paper ? 18 : 0, fits = Math.min(230 / logo.width, 90 / logo.height), w = logo.width * fits, h = logo.height * fits;
      x = W - 80 - w - pad; y = 1244 - h / 2;
      if (pad) { c.beginPath(); c.fillStyle = art.logo.paper; c.roundRect(x - pad, y - pad, w + 2 * pad, h + 2 * pad, 28); c.fill(); }
      c.drawImage(logo, x, y, w, h);
    }
    c.font = "600 34px Inter"; c.fillStyle = INK.light; lines = wrap(c, art.footer, logo ? 480 : 920);
    lines.forEach(function (l, i) { c.fillText(l, 80, H - 80 - (lines.length - 1 - i) * 44, 920); });
  }
  function save(canvas, asn) {
    canvas.toBlob(function (blob) {
      var file = new File([blob], "sfmix-2026-as" + asn + ".png", { type: "image/png" });
      // Phones: the share sheet, which can also save to photos. Elsewhere: a download.
      if (matchMedia("(pointer: coarse)").matches && navigator.canShare && navigator.canShare({ files: [file] })) {
        navigator.share({ files: [file] }).catch(function () {});
        return;
      }
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = file.name; a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    }, "image/png");
  }

  // Lights come on once, left to right, the first time a slide shows.
  function sweep(draw) {
    if (still.matches) { draw(1); return; }
    var t0;
    requestAnimationFrame(function tick(t) {
      t0 = t0 || t;
      var part = Math.min(1, (t - t0) / 900);
      draw(part);
      if (part < 1) requestAnimationFrame(tick);
    });
  }

  // The finish line: one shower of lights over the last slide, once.
  function shower() {
    var canvas = document.createElement("canvas"), hues = ["#ffb81c", "#ff6a3d", "#fff6df", "#bfe8dc"], t0, g, lights = [];
    canvas.className = "shower"; canvas.setAttribute("aria-hidden", "true");
    document.body.appendChild(canvas);
    g = fit(canvas);
    for (var i = 0; i < 110; i++) lights.push({ x: Math.random() * g.w, y: -Math.random() * g.h * 0.8, v: 190 + Math.random() * 230, r: 2.5 + Math.random() * 4, s: Math.random() * 7, h: hues[i % 4] });
    requestAnimationFrame(function fall(t) {
      t0 = t0 || t;
      var s = (t - t0) / 1000;
      g.c.clearRect(0, 0, g.w, g.h);
      lights.forEach(function (l) {
        g.c.beginPath(); g.c.fillStyle = l.h; dot(g.c, l.x + Math.sin(s * 2 + l.s) * 14, l.y + l.v * s, l.r); g.c.fill();
      });
      if (s < 5) requestAnimationFrame(fall); else canvas.remove();
    });
  }
  var all = document.querySelectorAll(".slide"), finished = still.matches;
  all[all.length - 1].addEventListener("wrapped:show", function () { if (!finished) { finished = true; shower(); } });

  document.querySelectorAll("[data-other]").forEach(function (b) {
    b.addEventListener("click", function () {
      var other = b.dataset.other, word = b.querySelector("span");
      b.style.minWidth = b.offsetWidth + "px";  // so the others stay where they are
      b.dataset.other = word.textContent; word.textContent = other;
    });
  });

  all.forEach(function (slide) {
    var data = slide.querySelector('script[type="application/json"]'), art = data && JSON.parse(data.textContent);
    var canvas = slide.querySelector("canvas"), shown = false, draw;
    if (!canvas) return;

    if (canvas.classList.contains("horse")) {
      var frame = 0, timer, stage = canvas.parentNode;
      loadHorse(canvas.dataset.horse).then(function (d) {
        var flames = lit(d, frame);
        function paint() { var g = fit(canvas); flames.draw(g.c, frame, 0, 0, g.w / flames.w); }
        function run() {
          clearInterval(timer);
          stage.classList.toggle("held", held);
          stage.setAttribute("aria-label", held ? "Let the horse run" : "Pause the horse");
          if (!held && !slide.inert && !document.hidden) timer = setInterval(function () { flames.step(++frame); paint(); }, 60);
        }
        new ResizeObserver(paint).observe(canvas);
        document.getElementById("story").addEventListener("wrapped:show", run);
        document.addEventListener("visibilitychange", run);
        stage.addEventListener("click", function () { held = !held; run(); });
        paint(); run();
      });
      return;
    }
    if (canvas.classList.contains("card")) {
      Promise.all([loadHorse(slide.ownerDocument.querySelector("[data-horse]").dataset.horse),
        document.fonts.load("40px Shrikhand"), document.fonts.load("600 40px Inter"), picture(art.logo && art.logo.src), picture(canvas.dataset.mark)]).then(function (r) { drawCard(canvas, art, r[0], r[3], r[4]); });
      slide.querySelector(".save").addEventListener("click", function () { save(canvas, art.asn); });
      return;
    }
    if (canvas.classList.contains("board")) draw = function (p) { drawBoard(canvas, p); };
    if (canvas.classList.contains("week")) draw = function (p) { drawWeek(canvas, art.week, p); };
    if (canvas.classList.contains("bridge")) {
      var picked = null, readout = slide.querySelector(".readout");
      draw = function (p) { drawBridge(canvas, art.days, p, picked); };
      var pick = function (i) {
        picked = Math.max(0, Math.min(art.days.length - 1, i));
        readout.textContent = localDay(art.days[picked][0]).toLocaleDateString("en-US", { weekday: "long", month: "long", day: "numeric" })
          + ": " + rate(art.days[picked][1]) + " on average";
        draw(1);
      };
      var touch = function (e) { pick(Math.floor((e.offsetX - 14) / (canvas.clientWidth - 28) * art.days.length)); };
      canvas.addEventListener("pointerdown", touch);
      canvas.addEventListener("pointermove", function (e) { if (e.pointerType === "mouse") touch(e); });
    }
    slide.addEventListener("wrapped:show", function () { if (!shown) { shown = true; sweep(draw); } });
    var width = 0;
    new ResizeObserver(function () { if (shown && canvas.clientWidth !== width) { width = canvas.clientWidth; draw(1); } }).observe(canvas);
  });
})();
