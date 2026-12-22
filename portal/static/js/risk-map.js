// Shared-risk map (design doc 020, "Shared risk"). Exact carrier routes are
// under NDA: this page is operators-only, and everything it draws comes from the
// portal itself (vendored MapLibre, basemap.js, the data in the page).
// Draws each member circuit's route as its own layer, the shared stretches
// coloured by distance band, the 500 m site circles the job leaves out, and other
// routes faintly. Chips above the map turn layers on and off (keys 1-9; double-click
// or Alt for only that one); the stretch bar steps the map from stretch to stretch.
(function () {
  "use strict";
  var el = document.getElementById("risk-map");
  var src = document.getElementById("risk-data");
  var layersEl = document.getElementById("risk-layers");
  var zonesEl = document.getElementById("risk-zones");
  if (!el || !src || typeof maplibregl === "undefined" || !window.SFMIXBasemap) return;
  var data = JSON.parse(src.textContent);
  var dark = SFMIXBasemap.dark;
  var C = dark
    ? { other: "#5b6b71", band25: "#f87171", band50: "#fbbf24", circle: "#e4e9ec", halo: "#0f1a1e",
        members: ["#5eead4", "#93c5fd", "#c4b5fd", "#f9a8d4", "#86efac", "#fdba74"] }
    : { other: "#9aa5a8", band25: "#dc2626", band50: "#d97706", circle: "#0b3640", halo: "#ffffff",
        members: ["#0f766e", "#1d4ed8", "#7c3aed", "#be185d", "#15803d", "#c2410c"] };
  var WIDTH = 2.5;
  var STRETCH_OPACITY = 0.55;
  var motion = !(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  function fc(features) { return { type: "FeatureCollection", features: features }; }
  function line(path, props) {
    return { type: "Feature", properties: props || {}, geometry: { type: "LineString", coordinates: path } };
  }
  function circle(lon, lat, r) {
    var pts = [], kx = 111320 * Math.cos(lat * Math.PI / 180), ky = 110540;
    for (var i = 0; i <= 64; i++) {
      var a = i / 64 * 2 * Math.PI;
      pts.push([lon + r * Math.cos(a) / kx, lat + r * Math.sin(a) / ky]);
    }
    return { type: "Feature", properties: {}, geometry: { type: "Polygon", coordinates: [pts] } };
  }
  function h(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function km(m) { return m >= 1000 ? (m / 1000).toFixed(1) + " km" : m + " m"; }
  function color(i) { return C.members[i % C.members.length]; }
  function dash(i) { return i ? [3 + i, 1.5] : null; }
  // A key the same colour and dash as the line on the map.
  function swatch(stroke, width, dashes, opacity) {
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", "28"); svg.setAttribute("height", "10"); svg.setAttribute("aria-hidden", "true");
    var l = document.createElementNS(ns, "line");
    l.setAttribute("x1", "1"); l.setAttribute("y1", "5"); l.setAttribute("x2", "27"); l.setAttribute("y2", "5");
    l.setAttribute("stroke", stroke); l.setAttribute("stroke-width", String(width));
    if (dashes) l.setAttribute("stroke-dasharray", dashes.map(function (d) { return d * width; }).join(" "));
    if (opacity) l.setAttribute("stroke-opacity", String(opacity));
    svg.appendChild(l);
    return svg;
  }

  // Frame the shared stretches if there are any, else the member routes.
  var routePts = [];
  data.members.forEach(function (m) { routePts = routePts.concat(m.path); });
  var stretchPts = [];
  data.stretches.forEach(function (s) { stretchPts = stretchPts.concat(s.path); });
  var routeBounds = SFMIXBasemap.bounds(routePts);
  var allBounds = SFMIXBasemap.bounds(stretchPts) || routeBounds;

  SFMIXBasemap.open(el, function (map) {
    map.addControl(new maplibregl.NavigationControl({ showCompass: false }), "top-right");
    map.addControl(new maplibregl.ScaleControl({ unit: "metric" }), "bottom-left");
    if (allBounds) map.fitBounds(allBounds, { padding: 64, maxZoom: 16, duration: 0 });

    function frame(b) {
      if (b) map.fitBounds(b, { padding: 80, maxZoom: 17, duration: motion ? 900 : 0, essential: false });
    }

    map.on("load", function () {
      map.addSource("others", { type: "geojson", data: fc(data.others.map(function (o) { return line(o.path, { cid: o.cid }); })) });
      map.addLayer({ id: "others", type: "line", source: "others",
        paint: { "line-color": C.other, "line-width": 1.5, "line-opacity": 0.6 } });
      map.addSource("circles", { type: "geojson",
        data: fc(data.sites.map(function (s) { return circle(s.lon, s.lat, data.site_radius_m); })) });
      map.addLayer({ id: "circles", type: "line", source: "circles",
        paint: { "line-color": C.circle, "line-width": 1, "line-dasharray": [2, 2], "line-opacity": 0.7 } });
      map.addSource("stretches", { type: "geojson",
        data: fc(data.stretches.map(function (s) { return line(s.path, { band: s.band, zone: s.zone }); })) });
      map.addLayer({ id: "stretches", type: "line", source: "stretches",
        layout: { "line-cap": "round", "line-join": "round" },
        paint: { "line-color": ["match", ["get", "band"], 25, C.band25, C.band50],
                 "line-width": ["interpolate", ["linear"], ["zoom"], 8, 10, 15, 22], "line-opacity": STRETCH_OPACITY } });
      data.members.forEach(function (m, i) {
        var id = "member-" + m.id;
        map.addSource(id, { type: "geojson", data: line(m.path, { cid: m.cid, i: i }) });
        map.addLayer({ id: id + "-halo", type: "line", source: id, paint: { "line-color": C.halo, "line-width": WIDTH + 1.5, "line-opacity": 0.5 } });
        var paint = { "line-color": color(i), "line-width": WIDTH };
        if (dash(i)) paint["line-dasharray"] = dash(i);
        map.addLayer({ id: id, type: "line", source: id, paint: paint });
      });
      data.sites.forEach(function (s) {
        var m = h("div", "route-site", s.slug);
        new maplibregl.Marker({ element: m, anchor: "left", offset: [-6, 0] }).setLngLat([s.lon, s.lat]).addTo(map);
      });

      // ── Layers: one chip per circuit, then the shared stretches, other routes, site circles.
      var groups = [];  // {key, layers, chip, member index or -1}
      function setShown(g, on) {
        g.on = on;
        g.layers.forEach(function (id) { map.setLayoutProperty(id, "visibility", on ? "visible" : "none"); });
        g.chip.setAttribute("aria-pressed", on ? "true" : "false");
        showAll.hidden = groups.every(function (x) { return x.on; });
      }
      function only(g) {
        groups.forEach(function (x) { if (x.member >= 0) setShown(x, x === g); });
      }
      // Hovering a circuit's chip picks out its line and fades the others.
      function emphasise(g) {
        data.members.forEach(function (m, i) {
          var id = "member-" + m.id, me = g && g.member === i;
          map.setPaintProperty(id, "line-width", me ? WIDTH * 2.2 : WIDTH);
          map.setPaintProperty(id, "line-opacity", !g || me ? 1 : 0.25);
          map.setPaintProperty(id + "-halo", "line-width", me ? WIDTH * 2.2 + 3 : WIDTH + 1.5);
          map.setPaintProperty(id + "-halo", "line-opacity", !g || me ? 0.5 : 0.15);
        });
      }
      function add(key, label, sw, layers, member, title) {
        var chip = h("button", "risk-chip");
        chip.type = "button";
        chip.title = title;
        chip.appendChild(sw);
        chip.appendChild(h("span", member >= 0 ? "font-mono" : "", label));
        if (member >= 0 && member < 9) chip.appendChild(h("kbd", "", String(member + 1)));
        chip.setAttribute("aria-pressed", "true");
        var g = { key: key, layers: layers, chip: chip, member: member, on: true };
        chip.addEventListener("click", function (e) {
          if (e.altKey && member >= 0) only(g); else setShown(g, !g.on);
        });
        if (member >= 0) {
          chip.addEventListener("dblclick", function () { only(g); });
          chip.addEventListener("mouseenter", function () { if (g.on) emphasise(g); });
          chip.addEventListener("focus", function () { if (g.on) emphasise(g); });
          chip.addEventListener("mouseleave", function () { emphasise(null); });
          chip.addEventListener("blur", function () { emphasise(null); });
        }
        groups.push(g);
        layersEl.appendChild(chip);
        return g;
      }
      layersEl.textContent = "";
      data.members.forEach(function (m, i) {
        add("m" + m.id, m.cid, swatch(color(i), WIDTH, dash(i)), ["member-" + m.id + "-halo", "member-" + m.id], i,
            (m.sites ? m.sites + ". " : "") + layersEl.dataset.chipTitle);
      });
      if (data.stretches.length) {
        add("stretches", layersEl.dataset.stretches, swatch(C.band25, 6, null, STRETCH_OPACITY), ["stretches"], -1, "");
      }
      if (data.others.length) add("others", layersEl.dataset.others, swatch(C.other, 2, null, 0.6), ["others"], -1, "");
      if (data.sites.length) add("circles", layersEl.dataset.circles, swatch(C.circle, 1.2, [2, 2]), ["circles"], -1, "");
      var showAll = h("button", "risk-chip risk-chip-reset", layersEl.dataset.all);
      showAll.type = "button";
      showAll.hidden = true;
      showAll.addEventListener("click", function () { groups.forEach(function (g) { setShown(g, true); }); });
      layersEl.appendChild(showAll);

      // ── Stretches: step the map from one to the next. cur -1 frames them all.
      var zones = data.zones || [], cur = -1, label = null, prev = null, next = null, pins = [];
      // A numbered pin at the middle of each stretch, when there is more than one.
      if (zones.length > 1) {
        zones.forEach(function (z, k) {
          var path = [];
          data.stretches.forEach(function (s) { if (s.zone === k) path = path.concat(s.path); });
          var pin = h("button", "risk-zone-pin", String(k + 1));
          pin.type = "button";
          pin.title = zonesEl.dataset.oneLabel.replace("{k}", k + 1).replace("{n}", zones.length).replace("{len}", km(z.length_m));
          pin.addEventListener("click", function (e) { e.stopPropagation(); go(k); });
          new maplibregl.Marker({ element: pin, anchor: "center" }).setLngLat(path[Math.floor(path.length / 2)]).addTo(map);
          pins.push(pin);
        });
      }
      document.querySelectorAll("[data-goto-stretch]").forEach(function (b) {
        var k = Number(b.dataset.gotoStretch);
        if (k < zones.length) {
          b.disabled = false;
          b.addEventListener("click", function () { go(k); el.scrollIntoView({ block: "nearest", behavior: motion ? "smooth" : "auto" }); });
        }
      });
      function go(k) {
        cur = k;
        pins.forEach(function (p, i) { p.classList.toggle("is-current", i === k); });
        if (k < 0) {
          frame(allBounds);
          map.setPaintProperty("stretches", "line-opacity", STRETCH_OPACITY);
        } else {
          frame(zones[k].bounds);
          map.setPaintProperty("stretches", "line-opacity", ["case", ["==", ["get", "zone"], k], 0.8, 0.18]);
        }
        if (label) {
          label.textContent = k < 0
            ? zonesEl.dataset.allLabel.replace("{n}", zones.length)
            : zonesEl.dataset.oneLabel.replace("{k}", k + 1).replace("{n}", zones.length).replace("{len}", km(zones[k].length_m));
        }
      }
      function step(d) {
        if (zones.length < 2) { if (zones.length) go(0); return; }
        go(cur < 0 ? (d > 0 ? 0 : zones.length - 1) : (cur + d + zones.length) % zones.length);
      }
      function btn(text, title, fn) {
        var b = h("button", "risk-chip", text);
        b.type = "button";
        b.title = title;
        b.addEventListener("click", fn);
        zonesEl.appendChild(b);
        return b;
      }
      zonesEl.textContent = "";
      if (zones.length > 1) {
        prev = btn("‹", zonesEl.dataset.prev, function () { step(-1); });
        prev.setAttribute("aria-label", zonesEl.dataset.prev);
        label = h("span", "risk-zone-label");
        label.setAttribute("aria-live", "polite");
        zonesEl.appendChild(label);
        next = btn("›", zonesEl.dataset.next, function () { step(1); });
        next.setAttribute("aria-label", zonesEl.dataset.next);
        btn(zonesEl.dataset.all, "", function () { go(-1); });
        go(-1);
      } else if (zones.length === 1) {
        btn(zonesEl.dataset.single.replace("{len}", km(zones[0].length_m)), "", function () { go(0); });
      }
      if (routeBounds) btn(zonesEl.dataset.routes, "", function () { go(-1); frame(routeBounds); if (label) label.textContent = zonesEl.dataset.routes; });

      document.addEventListener("keydown", function (e) {
        if (e.ctrlKey || e.metaKey || e.defaultPrevented) return;
        var t = e.target;
        if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
        var digit = /^Digit([1-9])$/.exec(e.code || "");
        if (digit) {
          var g = groups.filter(function (x) { return x.member === Number(digit[1]) - 1; })[0];
          if (!g) return;
          if (e.altKey) only(g); else setShown(g, !g.on);
          e.preventDefault();
        } else if (e.altKey) {
          return;
        } else if (e.key === "]" || e.key === "n") {
          step(1); e.preventDefault();
        } else if (e.key === "[" || e.key === "p") {
          step(-1); e.preventDefault();
        } else if (e.key === "0") {
          go(-1); e.preventDefault();
        }
      });

      // ── Hover (or tap) a line to see which circuits run there.
      var pop = new maplibregl.Popup({ closeButton: false, closeOnClick: false, className: "risk-pop", offset: 12, maxWidth: "20rem" });
      function hit(e) {
        var p = e.point, box = [[p.x - 6, p.y - 6], [p.x + 6, p.y + 6]];
        var ids = groups.filter(function (g) { return g.on; })
          .reduce(function (a, g) { return a.concat(g.layers); }, [])
          .filter(function (id) { return id !== "circles" && !/-halo$/.test(id); });
        var feats = ids.length ? map.queryRenderedFeatures(box, { layers: ids }) : [];
        var seen = {}, rows = [], band = null;
        feats.forEach(function (f) {
          var pr = f.properties;
          if (f.layer.id === "stretches") { band = band === 25 ? 25 : pr.band; return; }
          if (seen[pr.cid]) return;
          seen[pr.cid] = true;
          rows.push({ cid: pr.cid, i: f.layer.id === "others" ? -1 : pr.i });
        });
        if (!rows.length && band == null) { pop.remove(); map.getCanvas().style.cursor = ""; return; }
        rows.sort(function (a, b) { return (a.i < 0) - (b.i < 0) || a.i - b.i; });
        var box2 = h("div");
        rows.forEach(function (r) {
          var row = h("div", "risk-pop-row");
          row.appendChild(r.i >= 0 ? swatch(color(r.i), WIDTH, dash(r.i)) : swatch(C.other, 2, null, 0.6));
          row.appendChild(h("span", "font-mono", r.cid));
          if (r.i < 0) row.appendChild(h("span", "risk-pop-note", zonesEl.dataset.other));
          box2.appendChild(row);
        });
        if (band != null) box2.appendChild(h("div", "risk-pop-note", band === 25 ? zonesEl.dataset.band25 : zonesEl.dataset.band50));
        map.getCanvas().style.cursor = rows.length ? "pointer" : "";
        pop.setLngLat(e.lngLat).setDOMContent(box2).addTo(map);
      }
      map.on("mousemove", hit);
      map.on("click", hit);
      map.getCanvas().addEventListener("mouseleave", function () { pop.remove(); });
    });
  });
})();
