// Use the installed Renovate CLI's own rule and PR label processing.
import assert from "node:assert/strict";
import { readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const dist = dirname(realpathSync(process.argv[2]));
const load = path => import(pathToFileURL(resolve(dist, path)));
const { setPlatformApi } = await load("modules/platform/index.js");
const { applyPackageRules } = await load("util/package-rules/index.js");
const { prepareLabels } = await load("workers/repository/update/pr/labels.js");
setPlatformApi("github");

const preset = name => JSON.parse(readFileSync(new URL("../../" + name + ".json", import.meta.url)));
const defaults = preset("renovate-config").packageRules;
const checked = preset("checked-majors");
assert.deepEqual(preset("mend-majors").extends, [
  "github>FutureDevGuys/.github:mend", "github>FutureDevGuys/.github:checked-majors",
]);
for (const optedIn of [false, true]) {
  for (const updateType of ["major", "replacement"]) {
    for (const held of [false, true]) {
      const config = await applyPackageRules({
        depName: "example", labels: ["renovate"], updateType,
        packageRules: [
          ...defaults,
          ...(optedIn ? checked.packageRules : []),
          ...(held ? [{matchDepNames: ["example"], addLabels: ["manual-review"]}] : []),
        ],
      });
      const labels = new Set(prepareLabels(config));
      const automatic = optedIn && updateType === "major";
      if (automatic) {
        assert.equal(config.minimumReleaseAge, "3 days");
        assert.equal(config.internalChecksFilter, "strict");
      }
      assert(labels.has("automerge-candidate"));
      assert.equal(labels.has("checked-major"), automatic);
      assert.equal(labels.has("manual-review"), held || !automatic);
    }
  }
}
