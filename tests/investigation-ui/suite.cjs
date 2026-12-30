/* aegis-browser-suite: {"name": "investigation"} */
/* Activity investigation suite: one feature file per tested behaviour under
   features/, run in numeric filename order against the shared fixture. */
const fs = require("node:fs");
const path = require("node:path");
const { openFixture } = require("./fixture.cjs");

const FEATURE_FILE = /^\d{3}-[a-z0-9-]+\.cjs$/;

function featureFiles() {
  const folder = path.join(__dirname, "features");
  const names = fs.readdirSync(folder).sort();
  const files = [];
  for (const name of names) {
    if (!FEATURE_FILE.test(name)) {
      throw new Error(`unexpected file in investigation-ui/features: ${name}`);
    }
    files.push(path.join(folder, name));
  }
  if (!files.length) throw new Error("no investigation-ui feature files found");
  return files;
}

(async () => {
  const fixture = await openFixture();
  try {
    for (const file of featureFiles()) {
      const feature = require(file);
      if (typeof feature !== "function") {
        throw new Error(`${path.basename(file)} must export a function`);
      }
      await feature(fixture);
    }
    console.log("investigation activity filters and routed request details: PASS");
  } finally {
    await fixture.close();
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
