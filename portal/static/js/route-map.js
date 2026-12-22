// Circuit route map (design doc 020, "Route files"). Exact carrier routes are
// under NDA: this page is operators-only, and everything it draws comes from the
// portal itself (vendored MapLibre, the committed basemap, the route data in the
// page). No tile provider or CDN sees which routes an operator looks at.
(function () {
  "use strict";
  var el = document.getElementById("route-map");
  var src = document.getElementById("route-data");
  if (!el || !src || typeof maplibregl === "undefined") return;
  var data = JSON.parse(src.textContent);
  var dark = document.documentElement.getAttribute("data-theme") === "dark";
  var C = dark
    ? { bg: "#0f1a1e", water: "#16323b", road: "#33474f", accepted: "#5eead4", proposal: "#fbbf24", site: "#e4e9ec", halo: "#0f1a1e" }
    : { bg: "#f4f2ec", water: "#c9dfe7", road: "#d6d0c2", accepted: "#0f766e", proposal: "#d97706", site: "#0b3640", halo: "#ffffff" };

  function line(path) {
    return { type: "Feature", properties: {}, geometry: { type: "LineString", coordinates: path } };
  }

  // Frame everything there is: the sites, the accepted route, the proposals.
  var pts = data.sites.map(function (s) { return [s.lon, s.lat]; });
  if (data.accepted) pts = pts.concat(data.accepted.path);
  data.proposals.forEach(function (p) { pts = pts.concat(p.path); });
  var bounds = null;
  if (pts.length) {
    bounds = pts.reduce(function (b, p) {
      return [[Math.min(b[0][0], p[0]), Math.min(b[0][1], p[1])], [Math.max(b[1][0], p[0]), Math.max(b[1][1], p[1])]];
    }, [[pts[0][0], pts[0][1]], [pts[0][0], pts[0][1]]]);
  }

  var map = new maplibregl.Map({
    container: el,
    attributionControl: false,
    center: [-122.2, 37.6],
    zoom: 8.5,
    style: {
      version: 8,
      sources: {
        water: { type: "geojson", data: el.dataset.water },
        roads: { type: "geojson", data: el.dataset.roads }
      },
      layers: [
        { id: "bg", type: "background", paint: { "background-color": C.bg } },
        { id: "water", type: "fill", source: "water", paint: { "fill-color": C.water } },
        { id: "roads", type: "line", source: "roads", paint: { "line-color": C.road, "line-width": 1.2 } }
      ]
    }
  });
  map.addControl(new maplibregl.NavigationControl({ showCompass: false }), "top-right");
  map.addControl(new maplibregl.ScaleControl({ unit: "metric" }), "bottom-left");
  if (bounds) map.fitBounds(bounds, { padding: 48, maxZoom: 15, duration: 0 });

  map.on("load", function () {
    data.proposals.forEach(function (p) {
      var id = "proposal-" + p.id;
      map.addSource(id, { type: "geojson", data: line(p.path) });
      map.addLayer({ id: id, type: "line", source: id,
        paint: { "line-color": C.proposal, "line-width": 3, "line-dasharray": [2, 1.5] } });
    });
    if (data.accepted) {
      map.addSource("accepted", { type: "geojson", data: line(data.accepted.path) });
      map.addLayer({ id: "accepted-halo", type: "line", source: "accepted",
        paint: { "line-color": C.halo, "line-width": 7, "line-opacity": 0.8 } });
      map.addLayer({ id: "accepted", type: "line", source: "accepted",
        paint: { "line-color": C.accepted, "line-width": 4 } });
    }
    data.sites.forEach(function (s) {
      var m = document.createElement("div");
      m.className = "route-site";
      m.textContent = s.side + " · " + s.slug;
      new maplibregl.Marker({ element: m, anchor: "left", offset: [-6, 0] }).setLngLat([s.lon, s.lat]).addTo(map);
    });
  });

  // Show or hide a proposal from its checkbox in the list.
  document.querySelectorAll("input[data-proposal]").forEach(function (box) {
    box.addEventListener("change", function () {
      var id = "proposal-" + box.dataset.proposal;
      if (map.getLayer(id)) map.setLayoutProperty(id, "visibility", box.checked ? "visible" : "none");
    });
  });
})();
