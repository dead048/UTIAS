import { readFileSync, writeFileSync } from "node:fs";
import { feature } from "topojson-client";
import { geoContains } from "d3-geo";
const atlas = JSON.parse(
  readFileSync("node_modules/world-atlas/land-110m.json"),
);
const land = feature(atlas, atlas.objects.land);
let points = [];
for (let y = 0; y < 224; y += 4.1)
  for (let x = 0; x < 500; x += 4.1) {
    if (geoContains(land, [x / 1.39 - 180, 83 - y / 1.56]))
      points.push("M" + x.toFixed(1) + " " + y.toFixed(1) + "h0.01");
  }
writeFileSync("src/map.json", JSON.stringify(points.join("")));
