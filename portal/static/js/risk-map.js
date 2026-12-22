// Shared-risk map (design doc 020, "Shared risk"). Exact carrier routes are
// under NDA: this page is operators-only, and everything it draws comes from the
// portal itself (vendored MapLibre, basemap.js, the data in the page).
// Draws the member circuits' routes, the shared stretches coloured by distance
// band, the 500 m site circles the job leaves out, and other routes faintly.
(function () {
  "use strict";
  var el = document.getElementById("risk-map");
  var src = document.getElementById("risk-data");
  if (!el || !src || typeof maplibregl === "undefined" || !window.SFMIXBasemap) return;
  var data = JSON.parse(src.textContent);
  var dark = SFMIXBasemap.dark;
  var C = dark
    ? { other: "#5b6b71", band25: "#f87171", band50: "#fbbf24", circle: "#e4e9ec", halo: "#0f1a1e",
        members: ["#5eead4", "#93c5fd", "#c4b5fd", "#f9a8d4", "#86efac", "#fdba74"] }
    : { other: "#9aa5a8", band25: "#dc2626", band50: "#d97706", circle: "#0b3640", halo: "#ffffff",
        members: ["#0f766e", "#1d4ed8", "#7c3aed", "#be185d", "#15803d", "#c2410c"] };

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

  // Frame the shared stretches if there are any, else the member routes.
  var pts = [];
  data.stretches.forEach(function (s) { pts = pts.concat(s.path); });
  if (!pts.length) data.members.forEach(function (m) { pts = pts.concat(m.path); });
  var bounds = SFMIXBasemap.bounds(pts);

  SFMIXBasemap.open(el, function (map) {
    map.addControl(new maplibregl.NavigationControl({ showCompass: false }), "top-right");
    map.addControl(new maplibregl.ScaleControl({ unit: "metric" }), "bottom-left");
    if (bounds) map.fitBounds(bounds, { padding: 64, maxZoom: 16, duration: 0 });
    map.on("load", function () {
      map.addSource("others", { type: "geojson", data: fc(data.others.map(function (p) { return line(p); })) });
      map.addLayer({ id: "others", type: "line", source: "others",
        paint: { "line-color": C.other, "line-width": 1.5, "line-opacity": 0.6 } });
      map.addSource("circles", { type: "geojson",
        data: fc(data.sites.map(function (s) { return circle(s.lon, s.lat, data.site_radius_m); })) });
      map.addLayer({ id: "circles", type: "line", source: "circles",
        paint: { "line-color": C.circle, "line-width": 1, "line-dasharray": [2, 2], "line-opacity": 0.7 } });
      map.addSource("stretches", { type: "geojson",
        data: fc(data.stretches.map(function (s) { return line(s.path, { band: s.band }); })) });
      map.addLayer({ id: "stretches", type: "line", source: "stretches",
        layout: { "line-cap": "round", "line-join": "round" },
        paint: { "line-color": ["match", ["get", "band"], 25, C.band25, C.band50], "line-width": ["interpolate", ["linear"], ["zoom"], 8, 10, 15, 22], "line-opacity": 0.55 } });
      data.members.forEach(function (m, i) {
        var id = "member-" + m.id;
        map.addSource(id, { type: "geojson", data: line(m.path) });
        map.addLayer({ id: id + "-halo", type: "line", source: id, paint: { "line-color": C.halo, "line-width": 4, "line-opacity": 0.5 } });
        map.addLayer({ id: id, type: "line", source: id,
          paint: { "line-color": C.members[i % C.members.length], "line-width": 2.5,
                   "line-dasharray": i ? [3 + i, 1.5] : [1, 0] } });
      });
      data.sites.forEach(function (s) {
        var m = document.createElement("div");
        m.className = "route-site";
        m.textContent = s.slug;
        new maplibregl.Marker({ element: m, anchor: "left", offset: [-6, 0] }).setLngLat([s.lon, s.lat]).addTo(map);
      });
    });
  });
})();
