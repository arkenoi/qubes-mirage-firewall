#!/usr/bin/env python3
"""The Salt file, without Salt or Qubes: it is rendered as Salt renders it (Jinja, then YAML),
and the shell commands of its cmd.run states are run with a fake qvm-run and with a directory
of this test in place of the kernel directory. SLS=FILE tests another version of the file."""
import atexit, hashlib, os, re, shutil, subprocess, sys, tempfile
import jinja2, yaml

here = os.path.dirname(os.path.abspath(__file__))
top = os.path.join(here, "..", "..")
src = open(os.environ.get("SLS") or os.path.join(
    top, "SaltScriptToDownloadAndInstallMirageFirewallInQubes.sls")).read()
KDIR = "/var/lib/qubes/vm-kernels/mirage-firewall"
PINNED = open(os.path.join(top, "qubes-firewall-release.sha256")).read().split()[0]
npass = nfail = 0


def ok(cond, name):
    global npass, nfail
    npass, nfail = npass + bool(cond), nfail + (not cond)
    print("PASS" if cond else "FAIL", name)


tmp = tempfile.mkdtemp()
atexit.register(shutil.rmtree, tmp)
fakes = os.path.join(tmp, "bin")
os.mkdir(fakes)
for tool in "sh cat sort tail head mkdir mv rm chmod sha256sum".split():
    os.symlink(shutil.which(tool), os.path.join(fakes, tool))
with open(os.path.join(fakes, "qvm-run"), "w") as f:      # the download qube
    f.write("#!/bin/sh\necho \"$*\" >> \"$T/log\"\n"
            "case \"$*\" in\n"
            "*'cat qubes-firewall.xen') if [ -e \"$T/endless\" ]; then cat /dev/zero; else cat \"$T/image\"; fi ;;\n"
            "esac\n")
os.chmod(f.name, 0o755)


class Refused(Exception):
    pass


def salt_raise(msg):
    raise Refused(msg)


def world(name, installed=None, version=None, image=b"the release"):
    d = os.path.join(tmp, name)
    os.makedirs(d + "/k")
    for path, data in (("k/vmlinuz", installed), ("k/version.txt", version), ("image", image)):
        if data is not None:
            with open(os.path.join(d, path), "wb") as f:
                f.write(data)
    return d


def sh(d, cmd):
    return subprocess.run(["sh", "-c", cmd], env={"PATH": fakes, "T": d}, cwd=d, text=True,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=60)


def render(d, text, latest="v0.9.5"):
    """The states, as Salt would have them. [latest]: what a qube that is asked for it says."""
    def shell(cmd):
        if cmd.startswith("qubes-prefs"):
            return "a-template"
        if "qvm-run" in cmd:
            asked.append(cmd)
            return latest
        return sh(d, cmd).stdout.rstrip("\n")
    asked = []
    env = jinja2.Environment()
    env.tests["match"] = lambda txt, rgx: bool(re.match(rgx, txt))  # Salt's own two
    env.globals["raise"] = salt_raise
    out = env.from_string(text.replace(KDIR, d + "/k")).render(salt={"cmd.shell": shell})
    return yaml.safe_load(out) or {}, asked


def commands(states):
    for name, state in states.items():
        for arg in state.get("cmd.run", []):
            for cmd in arg.get("names", [arg["name"]] if "name" in arg else []):
                yield name, cmd


def apply(d, states):
    """Run them in order, up to the first that fails, as the states' requires have it."""
    for name, cmd in commands(states):
        r = sh(d, cmd)
        if r.returncode != 0:
            return name, r.stdout + r.stderr
    return None, ""


def read(d, path):
    try:
        with open(os.path.join(d, path), "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def pin(text, image):
    return text.replace(PINNED, hashlib.sha256(image).hexdigest())


ok('"%s"' % PINNED in src, "the hash in the file is the one of qubes-firewall-release.sha256")

d = world("fresh")
states, asked = render(d, src)
ok(not asked, "the name of the release does not come from a qube")
failed, said = apply(d, pinned := render(d, pin(src, b"the release"))[0])
ok(failed is None and read(d, "k/vmlinuz") == b"the release" and read(d, "k/version.txt") == b"v0.9.5\n"
   and "download/v0.9.5/qubes-firewall.xen" in (read(d, "log") or b"").decode(),
   "the image with the pinned hash is installed, and its version noted")
ok(pinned.get("create-sys-mirage-fw", {}).get("qvm.vm", [{}])[0].get("name") == "sys-mirage-fw",
   "the firewall qube is made")
ok(render(d, pin(src, b"the release"))[0] == {}, "applied again: nothing to do")

d = world("unchecked", installed=b"another image", version=b"v0.9.5\n")
failed, said = apply(d, render(d, pin(src, b"the release"))[0])
ok(failed is None and read(d, "k/vmlinuz") == b"the release",
   "the release by its version.txt, with an image of another hash: installed again")

d = world("other", installed=b"old kernel", version=b"v0.9.4\n", image=b"not the release")
failed, said = apply(d, render(d, src)[0])
ok(failed == "copy-mirage-kernel-to-dom0" and "not installed" in said and read(d, "k/vmlinuz") == b"old kernel"
   and read(d, "k/version.txt") == b"v0.9.4\n" and len(os.listdir(d + "/k")) == 2,
   "an image with another hash: refused, the installed kernel and its version stay")

d = world("endless", installed=b"old kernel", version=b"v0.9.4\n")
open(d + "/endless", "w").close()
states = render(d, re.sub(r"64 \* 1024 \* 1024", "1024 * 1024", src))[0]
if "head -c" in str(states):
    failed, said = apply(d, states)
    ok(failed and read(d, "k/vmlinuz") == b"old kernel" and len(os.listdir(d + "/k")) == 2,
       "an image without an end: cut off, refused, removed")
else:
    ok(False, "an image without an end: cut off, refused, removed (no limit on the copy)")

d = world("newer", installed=b"newer kernel", version=b"v0.10.0\n")
states = render(d, src)[0]
ok(not list(commands(states)) and "qvm.vm" not in str(states), "a newer release is there: left alone")
ok("test.show_notification" in str(states), "and the output says so")
d = world("unknown", installed=b"some kernel", version=b"x\"\nevil:\n  cmd.run:\n    - name: true\n")
states = render(d, src)[0]
ok(len(states) == 1 and "test.show_notification" in str(states),
   "a version.txt with something else in it: the same, and none of it in the states")

HOSTILE = "v0.9.5;echo${IFS}x>$T/ran;#"
d = world("hostile", version=b"v0.9.4\n")
try:
    states = render(d, src.replace('Release = "v0.9.5"', 'Release = "%s"' % HOSTILE), latest=HOSTILE)[0]
    for name, cmd in commands(states):
        sh(d, cmd)
    refused = False
except Refused:
    refused = True
ok(refused and read(d, "ran") is None, "a release name with shell characters: the file stops, nothing of it runs")

for what, bad in (("empty", ""), ("too short", PINNED[:-1]), ("with shell characters", PINNED + "; true")):
    try:
        render(world("hash-" + what.replace(" ", "-")), src.replace(PINNED, bad))
        refused = False
    except Refused:
        refused = True
    ok(refused, "a hash that is %s: the file stops" % what)

print("SUMMARY %d passed, %d failed" % (npass, nfail))
sys.exit(nfail != 0)
