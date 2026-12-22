// Basemap for the operator-only route maps (design doc 020): OpenStreetMap
// vector tiles served by the portal itself (network-map/basemap/fetch_tiles.py,
// Protomaps schema) when the role installed an extract, otherwise the committed
// water and freeways. No tile provider or CDN sees which places an operator
// looks at. SFMIXBasemap.open(el, onMap): el carries data-tiles, data-water and
// data-roads; onMap(map) is called with the new map.
(function () {
  "use strict";
  var dark = document.documentElement.getAttribute("data-theme") === "dark";
  var C = dark
    ? { bg: "#0f1a1e", water: "#16323b", road: "#33474f" }
    : { bg: "#f4f2ec", water: "#c9dfe7", road: "#d6d0c2" };

  function streetStyle(tj, base) {
    var P = dark
      ? { earth: "#121d21", park: "#16271f", urban: "#162226", water: "#16323b", building: "#22323a", buildingLine: "#2c3f47",
          minor: "#2b3c42", minorCase: "#0b1417", major: "#3d535b", majorCase: "#0b1417", highway: "#587480",
          highwayCase: "#0b1417", rail: "#6b7c83", label: "#a9b8bd", place: "#c6d2d6" }
      : { earth: "#f1eee6", park: "#dfeacf", urban: "#e8e3d6", water: "#c3dbe4", building: "#dcd4c6", buildingLine: "#c6bcaa",
          minor: "#ffffff", minorCase: "#cbc2b0", major: "#fde7b0", majorCase: "#d4b064", highway: "#f5c46f",
          highwayCase: "#c38f37", rail: "#8f8778", label: "#4f5a5e", place: "#253136" };
    function kind(k) { return ["in", ["get", "kind"], ["literal", k]]; }
    function w(a, b) { return ["interpolate", ["exponential", 1.6], ["zoom"], 10, a, 17, b]; }
    var road = function (id, kinds, color, casing, min, wide) {
      return [
        { id: id + "-case", type: "line", source: "osm", "source-layer": "roads", minzoom: min, filter: kind(kinds),
          layout: { "line-cap": "round", "line-join": "round" },
          paint: { "line-color": casing, "line-width": w(wide[0] + 1, wide[1] + 2) } },
        { id: id, type: "line", source: "osm", "source-layer": "roads", minzoom: min, filter: kind(kinds),
          layout: { "line-cap": "round", "line-join": "round" },
          paint: { "line-color": color, "line-width": w(wide[0], wide[1]) } }
      ];
    };
    var font = ["Noto Sans Regular"];
    var layers = [
      { id: "bg", type: "background", paint: { "background-color": P.earth } },
      { id: "earth", type: "fill", source: "osm", "source-layer": "earth", filter: ["==", ["geometry-type"], "Polygon"],
        paint: { "fill-color": P.earth } },
      { id: "urban", type: "fill", source: "osm", "source-layer": "landcover", filter: kind(["urban_area"]),
        paint: { "fill-color": P.urban } },
      // Industrial and commercial land: where the datacenters are.
      { id: "industrial", type: "fill", source: "osm", "source-layer": "landuse",
        filter: kind(["industrial", "commercial", "railway"]), paint: { "fill-color": P.urban } },
      { id: "park", type: "fill", source: "osm", "source-layer": "landuse",
        filter: kind(["park", "nature_reserve", "forest", "wood", "golf_course", "cemetery", "grass", "garden", "national_park"]),
        paint: { "fill-color": P.park } },
      { id: "water", type: "fill", source: "osm", "source-layer": "water", filter: ["==", ["geometry-type"], "Polygon"],
        paint: { "fill-color": P.water } },
      { id: "waterway", type: "line", source: "osm", "source-layer": "water", filter: ["==", ["geometry-type"], "LineString"],
        paint: { "line-color": P.water, "line-width": 1 } },
      { id: "buildings", type: "fill", source: "osm", "source-layer": "buildings", minzoom: 14,
        paint: { "fill-color": P.building, "fill-outline-color": P.buildingLine } }
    ]
      .concat(road("road-minor", ["minor_road", "other"], P.minor, P.minorCase, 12, [0.5, 7]))
      .concat(road("road-major", ["major_road"], P.major, P.majorCase, 9, [0.9, 10]))
      .concat(road("road-highway", ["highway"], P.highway, P.highwayCase, 7, [1.3, 13]))
      .concat([
        // Rail (BART, Caltrain, light rail, freight): kind "rail" in the roads layer.
        { id: "rail", type: "line", source: "osm", "source-layer": "roads", minzoom: 10, filter: kind(["rail"]),
          paint: { "line-color": P.rail, "line-width": w(0.6, 2), "line-dasharray": [3, 2] } },
        { id: "road-labels", type: "symbol", source: "osm", "source-layer": "roads", minzoom: 13,
          filter: ["all", kind(["highway", "major_road", "minor_road"]), ["has", "name"]],
          layout: { "symbol-placement": "line", "text-field": ["get", "name"], "text-font": font, "text-size": 11 },
          paint: { "text-color": P.label, "text-halo-color": P.earth, "text-halo-width": 1.5 } },
        { id: "place-labels", type: "symbol", source: "osm", "source-layer": "places",
          filter: kind(["locality", "neighbourhood", "macrohood", "suburb"]),
          layout: { "text-field": ["get", "name"], "text-font": ["Noto Sans Medium"],
                    "text-size": ["interpolate", ["linear"], ["zoom"], 8, 11, 14, 14] },
          paint: { "text-color": P.place, "text-halo-color": P.earth, "text-halo-width": 1.5 } }
      ]);
    return {
      version: 8,
      glyphs: base + "fonts/{fontstack}/{range}.pbf",
      sources: { osm: { type: "vector", tiles: [base + "{z}/{x}/{y}.mvt"], minzoom: tj.minzoom || 0,
                        maxzoom: tj.maxzoom || 15, bounds: tj.bounds, attribution: tj.attribution } },
      layers: layers
    };
  }

  function plainStyle(el) {
    return {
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
    };
  }

  function start(el, style, onMap) {
    onMap(new maplibregl.Map({
      container: el,
      attributionControl: style.sources.osm ? { compact: true } : false,
      center: [-122.2, 37.6],
      zoom: 8.5,
      maxZoom: 18,
      style: style
    }));
  }

  function open(el, onMap) {
    if (el.dataset.tiles) {
      var tilesUrl = new URL(el.dataset.tiles, window.location.href).href;
      var base = tilesUrl.slice(0, tilesUrl.lastIndexOf("/") + 1);
      fetch(tilesUrl, { credentials: "same-origin" })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (tj) { start(el, streetStyle(tj, base), onMap); })
        .catch(function () { start(el, plainStyle(el), onMap); });
    } else {
      start(el, plainStyle(el), onMap);
    }
  }

  // Frame a set of [lon, lat] points; null when there are none.
  function bounds(pts) {
    if (!pts.length) return null;
    return pts.reduce(function (b, p) {
      return [[Math.min(b[0][0], p[0]), Math.min(b[0][1], p[1])], [Math.max(b[1][0], p[0]), Math.max(b[1][1], p[1])]];
    }, [[pts[0][0], pts[0][1]], [pts[0][0], pts[0][1]]]);
  }

  window.SFMIXBasemap = { open: open, bounds: bounds, dark: dark };
})();

