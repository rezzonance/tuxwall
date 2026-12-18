#!/usr/bin/env python3
"""License files: TuxWall is AGPL-3.0-only with the TuxWall Plugin Exception
(from 3.6.0; up to 3.5.3 it was MIT). This check fails when

- LICENSE is not the verbatim AGPLv3 text from gnu.org (GitHub only detects
  the license from an unmodified file);
- LICENSE-PLUGIN-EXCEPTION or NOTICE is missing, or NOTICE drops a required
  third-party credit (Leaflet BSD text, qrcode.js, Natural Earth, DB-IP
  CC BY 4.0, the ChatGPT artwork note, the trademark line);
- pkg/usr/share/doc/tuxwall/copyright is not machine-readable DEP-5, or the
  AGPL and exception texts embedded in it differ from LICENSE and
  LICENSE-PLUGIN-EXCEPTION (AGPL is not in /usr/share/common-licenses, so
  the package must carry the full text);
- a plugin's plugin.json has no "license": "AGPL-3.0-only", or
  tools/build-plugin-catalog.py stops copying the field into the catalog;
- README still advertises MIT for TuxWall, or lacks the AGPL badge, the
  "releases up to 3.5.3 were MIT" sentence or the DCO sign-off rule;
- the dashboard loses its source-code link (AGPL section 13) or the DB-IP
  credit on the attack map (CC BY 4.0).

    python3 tools/license_check.py
"""
import glob
import hashlib
import json
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# sha256 of https://www.gnu.org/licenses/agpl-3.0.txt (661 lines, Dec 2026)
AGPL_SHA256 = "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"
SPDX = "AGPL-3.0-only"

PASS = FAIL = 0


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def read(rel):
    try:
        with open(os.path.join(REPO, rel), encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


def dep5_unfold(block):
    """Continuation lines of a DEP-5 field back to plain text."""
    out = []
    for line in block.split("\n"):
        if not line.startswith(" "):
            break
        out.append("" if line == " ." else line[1:])
    return "\n".join(out)


def main():
    lic = read("LICENSE")
    check(hashlib.sha256(lic.encode()).hexdigest() == AGPL_SHA256, "LICENSE is the verbatim AGPLv3 text")
    exc = read("LICENSE-PLUGIN-EXCEPTION")
    check("section 7" in exc and "Plugin Interface" in exc and SPDX in exc, "LICENSE-PLUGIN-EXCEPTION present")

    notice = read("NOTICE")
    for needle in ("AGPL-3.0-only", "3.5.3", "MIT License", "Leaflet", "Redistributions in binary form",
                   "Kazuhiko Arase", "Natural Earth", "DB-IP", "CC BY 4.0", "ChatGPT",
                   "name and logo are not licensed", "Ubiquiti", "OpenWrt"):
        check(needle in notice, "NOTICE mentions %r" % needle)

    cp = read("pkg/usr/share/doc/tuxwall/copyright")
    check(cp.startswith("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"),
          "copyright: DEP-5 header")
    check("\nFiles: *\n" in cp and "\nLicense: %s with TuxWall-Plugin-exception\n" % SPDX in cp,
          "copyright: Files: * under %s with the exception" % SPDX)
    marker = "\nLicense: %s with TuxWall-Plugin-exception\n" % SPDX
    para = cp.split(marker)[-1] if cp.count(marker) >= 2 else ""
    body = dep5_unfold(para)
    check(exc.strip() in body, "copyright: embeds LICENSE-PLUGIN-EXCEPTION verbatim")
    check(lic.strip() in body, "copyright: embeds LICENSE verbatim")
    for name in ("BSD-2-Clause", "MIT"):
        check(cp.count("License: %s\n" % name) == 2, "copyright: %s used and its text given" % name)

    manifests = sorted(glob.glob(os.path.join(REPO, "plugins", "*", "plugin.json")))
    check(len(manifests) >= 1, "plugins found")
    for m in manifests:
        with open(m, encoding="utf-8") as fh:
            data = json.load(fh)
        check(data.get("license") == SPDX, "%s: license %s" % (os.path.relpath(m, REPO), SPDX))
    check('"license"' in read("tools/build-plugin-catalog.py"), "build-plugin-catalog.py copies the license field")
    cat = json.loads(read("plugins/catalog.json") or "{}")
    check(all(p.get("license") == SPDX for p in cat.get("plugins", [])) and cat.get("plugins"),
          "plugins/catalog.json: every entry has the license")

    readme = read("README.md")
    check("license-MIT" not in readme and "released under the **MIT License**" not in readme,
          "README no longer advertises MIT for TuxWall")
    check("license-AGPL--3.0--only" in readme, "README: AGPL badge")
    check("3.5.3" in readme.split("## License", 1)[-1], "README License section: releases up to 3.5.3 were MIT")
    check("Signed-off-by" in readme and "git commit -s" in readme, "README: DCO sign-off rule")

    idx = read("www/index.html")
    check("github.com/rezzonance/tuxwall" in idx and SPDX in idx, "dashboard: source code link + license (AGPL s.13)")
    wm = read("www/scripts/worldmap.js")
    check("db-ip.com" in wm and "IP Geolocation by DB-IP" in wm, "attack map credits DB-IP (CC BY 4.0)")

    print("license_check: {} passed, {} failed".format(PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
