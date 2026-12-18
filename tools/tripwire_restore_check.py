#!/usr/bin/env python3
"""pkg/usr/local/sbin/tuxwall-tripwire-restore (maintainer helper: re-apply
the dashboard from a repo branch after a package upgrade), run against a
scratch web root, a throwaway git repo and stubbed systemctl / dpkg-query:

    python3 tools/tripwire_restore_check.py

Covers (3.6.0, after the api_server.py split): every includes/*.py of the
branch is restored, including a module the branch adds; a file that fails
its check stops the restore before anything is installed; when the API does
not come back, the old files return and the added ones are removed again;
TUXWALL_VERSION is synced to the installed package.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "pkg", "usr", "local", "sbin", "tuxwall-tripwire-restore")
PASS = FAIL = 0
FRONT = ["index.html", "scripts/dashboard.js", "css/bento.css", "css/buttons.css", "css/enhance.css",
         "css/insights.css", "css/netmap.css", "css/themes.css", "css/worldmap.css", "scripts/buttons.js",
         "scripts/enhance.js", "scripts/insights.js", "scripts/netmap.js", "scripts/worldmap.js"]


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


def git(repo, *args):
    subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid"))


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def read(path):
    with open(path) as fh:
        return fh.read()


def setup(tmp, api_ok=True, broken=None):
    repo, www, bk, stub = (os.path.join(tmp, d) for d in ("repo", "www", "backup", "bin"))
    git(tmp, "init", "-q", "-b", "main", repo)
    mods = {"api_server.py": 'TUXWALL_VERSION = "3.6.0-dev"\nimport sqm\n', "sqm.py": "X = 2\n",
            "autoban.py": "Y = 1\n"}                       # autoban.py: added by the branch
    if broken:
        mods[broken] = "def (:\n"
    for m, t in mods.items():
        write(os.path.join(repo, "www", "includes", m), t)
    write(os.path.join(repo, "www", "includes", "sub", "skip.py"), "Z = 1\n")     # not a module of includes/
    for f in FRONT:
        write(os.path.join(repo, "www", f), '<script src="a.js?v=1"></script>\n' if f == "index.html" else "new\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "x")
    # live: the older release, without autoban.py
    write(os.path.join(www, "includes", "api_server.py"), 'TUXWALL_VERSION = "3.5.3"\n')
    write(os.path.join(www, "includes", "sqm.py"), "X = 1\n")
    for f in FRONT:
        write(os.path.join(www, f), "old\n")
    os.makedirs(stub)
    write(os.path.join(stub, "systemctl"), "#!/bin/sh\necho \"$*\" >> %s/systemctl.log\n"
          "case \"$*\" in *is-active*tuxwall) exit %d ;; esac\nexit 0\n" % (tmp, 0 if api_ok else 3))
    write(os.path.join(stub, "dpkg-query"), "#!/bin/sh\necho 3.6.0\n")
    write(os.path.join(stub, "sleep"), "#!/bin/sh\nexit 0\n")
    write(os.path.join(stub, "curl"), "#!/bin/sh\nprintf 401\n")             # never the live API
    write(os.path.join(stub, "tuxwall-tripwire"), "#!/bin/sh\necho engine-status\n")
    for f in os.listdir(stub):
        os.chmod(os.path.join(stub, f), 0o755)
    src = read(SCRIPT)
    src = src.replace("WWW=/var/www/html", "WWW=" + www).replace("BACKUP=/root/config-backup-archive/etc-tuxwall", "BACKUP=" + bk)
    src = src.replace("[[ $EUID -eq 0 ]] ||", "true ||").replace("/usr/local/sbin/tuxwall-tripwire status", "tuxwall-tripwire status")
    check(www in src and bk in src and "true ||" in src and "/usr/local/sbin/" not in src.split("set -euo")[1],
          "sandbox: paths patched in, nothing of the real system is called")
    script = os.path.join(tmp, "restore.sh")
    write(script, src)
    env = dict(os.environ, PATH=stub + ":" + os.environ["PATH"], TUXWALL_REPO=repo, BRANCH="main")
    r = subprocess.run(["bash", script], capture_output=True, text=True, env=env, timeout=120)
    return r, www, bk


def t_restore():
    with tempfile.TemporaryDirectory() as tmp:
        r, www, bk = setup(tmp)
        check(r.returncode == 0, "restore ok (%s)" % r.stdout[-300:] + r.stderr[-300:])
        inc = os.path.join(www, "includes")
        check(sorted(os.listdir(inc)) == ["api_server.py", "autoban.py", "sqm.py"],
              "every includes/*.py of the branch, the added module too, no sub-directory file (%s)" % sorted(os.listdir(inc)))
        check(read(os.path.join(inc, "sqm.py")) == "X = 2\n", "changed module restored")
        check('TUXWALL_VERSION = "3.6.0"' in read(os.path.join(inc, "api_server.py")), "version synced to the package")
        check(read(os.path.join(www, "scripts", "dashboard.js")) == "new\n", "front-end files restored")
        check(re.search(r"a\.js\?v=\d{12}", read(os.path.join(www, "index.html"))), "index.html cache-busted")
        check(any(n.startswith("sqm.py.pre-tripwire-restore-") for n in os.listdir(bk)), "old module backed up")
        check(oct(os.stat(os.path.join(inc, "autoban.py")).st_mode & 0o777) == "0o644", "installed 0644")


def t_broken():
    with tempfile.TemporaryDirectory() as tmp:
        r, www, bk = setup(tmp, broken="zz_last.py")
        inc = os.path.join(www, "includes")
        check(r.returncode != 0 and "SANITY FAIL: includes/zz_last.py" in r.stdout, "a broken module stops the restore")
        check(sorted(os.listdir(inc)) == ["api_server.py", "sqm.py"] and read(os.path.join(inc, "sqm.py")) == "X = 1\n"
              and read(os.path.join(www, "index.html")) == "old\n", "nothing installed (dashboard untouched)")
        check(not os.path.exists(os.path.join(tmp, "systemctl.log")), "API not restarted")


def t_rollback():
    with tempfile.TemporaryDirectory() as tmp:
        r, www, bk = setup(tmp, api_ok=False)
        inc = os.path.join(www, "includes")
        check(r.returncode != 0 and "rolled back" in r.stdout, "API down after the restore: rolled back")
        check(sorted(os.listdir(inc)) == ["api_server.py", "sqm.py"], "the added module removed again (%s)" % sorted(os.listdir(inc)))
        check(read(os.path.join(inc, "sqm.py")) == "X = 1\n" and "3.5.3" in read(os.path.join(inc, "api_server.py")),
              "old modules back")
        check(read(os.path.join(www, "css", "bento.css")) == "old\n", "old front-end files back")


def t_static():
    src = read(SCRIPT)
    check("includes/sqm.py" not in src and "includes/api_server.py includes/" not in src,
          "no hand-kept module list (it went stale with every new module)")


if not shutil.which("git"):
    print("tripwire_restore_check: git missing")
    sys.exit(1)
for t in (t_restore, t_broken, t_rollback, t_static):
    try:
        t()
    except Exception as exc:
        check(False, "%s raised %r" % (t.__name__, exc))
print("tripwire_restore_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
