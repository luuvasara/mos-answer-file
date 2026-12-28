#!/usr/bin/env python3
"""Answer file for MOS: settings put on the boot stick before its first start.

On another computer:  answerfile.py check answers.json
                      answerfile.py put answers.json /media/MOS      (or a MOS image file)
On MOS itself:        answerfile.py apply        (started by optional/scripts/post-start.sh)

Python standard library only. On MOS the settings are handed to MOS's own API, so MOS's own
validation applies; only the two password hashes are written by this file, because the API
takes clear-text passwords only.
"""

import base64
import copy
import datetime
import fcntl
import glob
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time

VERSION = "0.1.0"

# Paths on MOS
BOOT = "/boot"
ANSWERS = BOOT + "/config/answers.json"
APPLIED = BOOT + "/config/answers.applied.json"
RESULT = BOOT + "/config/answers-result.txt"
STATE = BOOT + "/config/answers.state.json"
NETBACKUP = BOOT + "/config/network.json.before-answers"
NETWORK = BOOT + "/config/network.json"
API_DIR = BOOT + "/config/api"
SYSTEM_DIR = BOOT + "/config/system"
SSH_DIR = BOOT + "/config/ssh/root"
ROOT_SSH = "/root/.ssh"
PLUGINS = BOOT + "/optional/plugins"
PLUGIN_CACHE = "/var/mos/mos-plugins"
SOCKET = "/run/mos-api.sock"
LOCK = "/run/answerfile.lock"
SYSNET = os.environ.get("ANSWERFILE_SYSNET", "/sys/class/net")

HOOK_MARK = "# mos-answer-file"
HOOK = ("if [ -f /boot/config/answers.json ]; then setsid -f python3 /boot/optional/answers/answerfile.py apply "
        ">>/var/log/answerfile.log 2>&1 </dev/null; fi " + HOOK_MARK)
REMOVED = "(removed after use)"

SERVICES = ("ssh", "samba", "samba_discovery", "nfs", "rsync_daemon", "remote_mounting")
NOTIFY_KEYS = ("name", "enabled", "user", "token", "url", "method", "headers", "body",
               "alert_mapping", "color_prio", "levels")

# name, example, why. "fields" prints this and the README repeats it (a test keeps them equal).
FIELDS = [
    ("hostname", '"nas"', "Name of the server on the network. Without it MOS is called MOS."),
    ("timezone", '"Europe/Berlin"', "Schedules and log times follow it. Without it: Europe/London."),
    ("keymap", '"de"', "Keyboard layout of the screen console, so the root password can be typed there."),
    ("network.interface", '"auto", "eth1" or "aa:bb:cc:dd:ee:ff"',
     "Which network port the address is for. auto (default) takes the wired port that has a link, "
     "because the names are not known before the first start."),
    ("network.dhcp", "true", "true: the router hands out the address (MOS's default)."),
    ("network.address", '"192.168.1.10/24"',
     "Fixed address with the prefix length, so the server is always found at the same place. "
     "Without dhcp."),
    ("network.gateway", '"192.168.1.1"',
     "Router for traffic out of the network. It is also the test of a fixed address: if it does "
     "not answer, the old setting comes back."),
    ("network.dns", '["192.168.1.1"]', "Name servers. A fixed address gets none from anywhere else."),
    ("network.check", '"gateway" or "none"',
     'gateway (default) takes the change back when the router does not answer. "none" is for a '
     "network without a router that answers."),
    ("root.ssh_keys", '["ssh-ed25519 AAAA... me@laptop"]',
     "Public keys that may log in as root over SSH. A public key is not a secret."),
    ("root.password_hash", '"$6$salt$..."',
     "Root password for the screen console and SSH, as a hash (openssl passwd -6). Stock MOS has "
     "no root password until setup, so without this the admin hash is used for root too."),
    ("admin.username", '"anna"', "The web login. Small letters, numbers, - and _."),
    ("admin.password_hash", '"$2b$10$..."',
     "bcrypt hash, the only kind MOS's login reads (mkpasswd -m bcrypt, or htpasswd -nBC 10 anna "
     "and take what follows the colon). Without admin the setup page shows as usual."),
    ("admin.language", '"en"', "Language of the web pages for this user."),
    ("notifications", '[{"name": "ntfy", "enabled": true, "url": "https://ntfy.sh/my-topic"}]',
     "Notification providers, so that the first warnings reach you. Fields as in MOS: "
     + ", ".join(NOTIFY_KEYS) + "."),
    ("hub.repositories", '["https://github.com/luuvasara/mos-templates"]',
     "MOS Hub repositories to add to the ones MOS already has."),
    ("plugins", '["mos-userscripts"]',
     "Plugins to install from the hub, by repository name. The newest release is taken. Needs the "
     "internet at the first start."),
    ("services.<name>", "true or false",
     "Turns a service on or off: " + ", ".join(SERVICES) + ". Not listed: stays as MOS ships it."),
    ("list_disks", "true",
     "Writes the disks and file systems found into the result file, to plan pools and arrays. "
     "Nothing is mounted, formatted or changed."),
    ("apply_to_configured_system", "true",
     "Needed when MOS has already been set up, so that a forgotten file on an old stick changes nothing."),
]

EXAMPLE = """{
  // Lines that start with // are comments. Every field may be left out.
  // "answerfile.py fields" says what each one does.
  "hostname": "nas",
  "timezone": "Europe/Berlin",

  // the wired port that has a link, address from the router
  "network": { "interface": "auto", "dhcp": true },

  // fixed address instead:
  // "network": { "address": "192.168.1.10/24", "gateway": "192.168.1.1", "dns": ["192.168.1.1"] },

  "root": {
    "ssh_keys": ["ssh-ed25519 AAAAC3... you@yourpc"],
    "password_hash": "PASTE the output of: openssl passwd -6"
  },
  "admin": {
    "username": "anna",
    "password_hash": "PASTE the output of: mkpasswd -m bcrypt"
  },
  "hub": { "repositories": ["https://github.com/luuvasara/mos-templates"] },
  "plugins": ["mos-userscripts"],
  "list_disks": true
}
"""


class Bad(Exception):
    """A value that cannot be used; the message is for the person."""


# ---------------------------------------------------------------- the rules (maker and MOS)

def parse(text):
    """JSON plus whole-line // comments, BOM and Windows line ends."""
    text = text.lstrip("\ufeff")
    lines = ["" if line.lstrip().startswith("//") else line for line in text.split("\n")]
    try:
        data = json.loads("\n".join(lines))
    except json.JSONDecodeError as e:
        raise Bad("the file is not valid JSON: line %d, column %d: %s" % (e.lineno, e.colno, e.msg))
    if not isinstance(data, dict):
        raise Bad("the file must be one JSON object: { ... }")
    return data


def text_value(v, what):
    if not isinstance(v, str) or not v.strip():
        raise Bad("%s must be a non-empty text" % what)
    if any(ord(c) < 32 for c in v):
        raise Bad("%s must not contain line breaks or control characters" % what)
    return v.strip()


def flag(v, what):
    if not isinstance(v, bool):
        raise Bad("%s must be true or false (without quotes)" % what)
    return v


def v_hostname(v):
    v = text_value(v, "hostname")
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?", v):
        raise Bad("hostname: letters, numbers and - only, at most 63 (example: nas)")
    return v


def v_timezone(v):
    v = text_value(v, "timezone")
    if not re.fullmatch(r"[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}", v):
        raise Bad("timezone: a zone name like Europe/Berlin")
    zones = "/usr/share/zoneinfo"
    if os.path.isdir(zones) and not os.path.isfile(os.path.join(zones, v)):
        raise Bad("timezone: there is no zone %s (example: Europe/Berlin)" % v)
    return v


def v_keymap(v):
    v = text_value(v, "keymap")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", v):
        raise Bad("keymap: a layout name like us or de")
    return v


def v_network(v):
    if not isinstance(v, dict):
        raise Bad("network must be an object, example: {\"dhcp\": true}")
    unknown = sorted(set(v) - {"interface", "dhcp", "address", "gateway", "dns", "check"})
    if unknown:
        raise Bad("network: unknown field %s (the whole network part is skipped)" % ", ".join(unknown))
    out = {"interface": text_value(v.get("interface", "auto"), "network.interface"),
           "check": v.get("check", "gateway")}
    if not re.fullmatch(r"auto|[A-Za-z0-9._-]{1,15}|([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", out["interface"]):
        raise Bad("network.interface: auto, a name like eth0, or a MAC address")
    if out["check"] not in ("gateway", "none"):
        raise Bad('network.check: "gateway" or "none"')
    dhcp = flag(v.get("dhcp", "address" not in v), "network.dhcp")
    out["dhcp"] = dhcp
    if dhcp:
        if set(v) & {"address", "gateway", "dns"}:
            raise Bad("network: dhcp true does not go with address, gateway or dns")
        return out
    if "address" not in v:
        raise Bad("network.address is needed when dhcp is false, example: 192.168.1.10/24")
    address = text_value(v["address"], "network.address")
    if "/" not in address:
        raise Bad("network.address needs the prefix length, example: %s/24" % address)
    try:
        iface = ipaddress.IPv4Interface(address)
    except ValueError:
        raise Bad("network.address: not an IPv4 address with prefix: %s" % address)
    net = iface.network
    if net.prefixlen < 31 and iface.ip in (net.network_address, net.broadcast_address):
        raise Bad("network.address %s is the network or broadcast address of %s" % (iface.ip, net))
    if iface.ip.is_loopback or iface.ip.is_multicast or iface.ip.is_unspecified:
        raise Bad("network.address %s cannot be a server's address" % iface.ip)
    out["address"] = str(iface)
    if "gateway" in v:
        try:
            gw = ipaddress.IPv4Address(text_value(v["gateway"], "network.gateway"))
        except ValueError:
            raise Bad("network.gateway: not an IPv4 address")
        if gw not in net or gw == iface.ip:
            raise Bad("network.gateway %s must be another address inside %s" % (gw, net))
        out["gateway"] = str(gw)
    elif out["check"] == "gateway":
        raise Bad('network.gateway is needed to test a fixed address (or set "check": "none")')
    dns = v.get("dns", [])
    if not isinstance(dns, list):
        raise Bad('network.dns must be a list, example: ["192.168.1.1"]')
    try:
        out["dns"] = [str(ipaddress.ip_address(d)) for d in dns]
    except ValueError as e:
        raise Bad("network.dns: %s" % e)
    return out


def v_ssh_key(v):
    v = text_value(v, "root.ssh_keys")
    if "PRIVATE KEY" in v:
        raise Bad("root.ssh_keys: this is a private key; use the .pub file")
    parts = v.split()
    kinds = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
    if len(parts) < 2 or parts[0] not in kinds:
        raise Bad("root.ssh_keys: a key line starts with its type, like ssh-ed25519 AAAA... (the .pub file)")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        blob = b""
    name = parts[0].encode()
    if blob[:4 + len(name)] != len(name).to_bytes(4, "big") + name or len(blob) < len(name) + 36:
        raise Bad("root.ssh_keys: the key is cut off or damaged; copy the whole line of the .pub file")
    return v


ADMIN_HELP = "make one with: mkpasswd -m bcrypt   (or: htpasswd -nBC 10 name, the part after the colon)"
ROOT_HELP = "make one with: openssl passwd -6   (or: mkpasswd -m sha-512)"


def v_admin_hash(v):
    if not isinstance(v, str) or not re.fullmatch(r"\$2[aby]\$(0[4-9]|1[0-6])\$[./A-Za-z0-9]{53}", v):
        raise Bad("admin.password_hash is not a bcrypt hash (a clear-text password is refused: it "
                  "would lie readable on the stick); " + ADMIN_HELP)
    return v


def v_root_hash(v):
    good = (r"\$6\$(rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}",
            r"\$5\$(rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}",
            r"\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{43}",
            r"\$2[aby]\$(0[4-9]|1[0-6])\$[./A-Za-z0-9]{53}")
    if not isinstance(v, str) or not any(re.fullmatch(p, v) for p in good):
        raise Bad("root.password_hash is not a password hash (a clear-text password is refused); " + ROOT_HELP)
    return v


def v_username(v):
    v = text_value(v, "admin.username")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", v) or v in ("root", "daemon", "bin", "sys", "nobody", "sshd"):
        raise Bad("admin.username: small letters, numbers, - and _, not a system name like root")
    return v


def v_notification(v):
    if not isinstance(v, dict):
        raise Bad("notifications: each entry is an object with a name")
    name = text_value(v.get("name"), "notifications: name")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or name.lower() == "email":
        raise Bad("notifications: name %r: letters, numbers, - and _ (email is set in MOS itself)" % name)
    unknown = sorted(set(v) - set(NOTIFY_KEYS))
    if unknown:
        raise Bad("notifications %s: unknown field %s" % (name, ", ".join(unknown)))
    if "enabled" in v:
        flag(v["enabled"], "notifications %s: enabled" % name)
    return v


def v_url(v):
    v = text_value(v, "hub.repositories")
    if not re.fullmatch(r"https://[A-Za-z0-9._-]+(:\d+)?/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/?", v):
        raise Bad("hub.repositories: an address like https://github.com/owner/repository (without a "
                  "password in it)")
    return v.rstrip("/")


def v_plugin(v):
    v = text_value(v, "plugins")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", v):
        raise Bad("plugins: a repository name like mos-userscripts, not %r" % v)
    return v


def v_list(one):
    def check(v, errors, what):
        if not isinstance(v, list):
            errors.append("%s must be a list: [ ... ]" % what)
            return []
        out = []
        for entry in v:
            try:
                out.append(one(entry))
            except Bad as e:
                errors.append(str(e))
        return out
    return check


def validate(data):
    """Returns (accepted settings, problems). A wrong value drops only its own part."""
    out, errors = {}, []

    def one(src, key, fn, dst, name=None):
        if key in src:
            try:
                dst[name or key] = fn(src[key])
            except Bad as e:
                errors.append(str(e))

    def group(key, allowed):
        v = data.get(key, {})
        if not isinstance(v, dict):
            errors.append("%s must be an object { ... }" % key)
            return {}
        for k in sorted(set(v) - set(allowed)):
            if "password" in k or k in ("pass", "pw"):
                errors.append("%s.%s: a clear-text password is refused (it would lie readable on the "
                              "stick); use %s.password_hash, %s"
                              % (key, k, key, ADMIN_HELP if key == "admin" else ROOT_HELP))
            else:
                errors.append("unknown field %s.%s (ignored)" % (key, k))
        return v

    for k in sorted(set(data) - set(KNOWN)):
        errors.append("unknown field %s (ignored)" % k)
    one(data, "hostname", v_hostname, out)
    one(data, "timezone", v_timezone, out)
    one(data, "keymap", v_keymap, out)
    one(data, "network", v_network, out)
    one(data, "list_disks", lambda v: flag(v, "list_disks"), out)
    one(data, "apply_to_configured_system", lambda v: flag(v, "apply_to_configured_system"), out)

    root = group("root", ("ssh_keys", "password_hash"))
    if "ssh_keys" in root:
        keys = v_list(v_ssh_key)(root["ssh_keys"], errors, "root.ssh_keys")
        if keys:
            out["ssh_keys"] = keys
    one(root, "password_hash", v_root_hash, out, "root_hash")

    admin = group("admin", ("username", "password_hash", "language"))
    if "admin" in data and isinstance(data["admin"], dict):
        got = {}
        one(admin, "username", v_username, got)
        one(admin, "password_hash", v_admin_hash, got)
        one(admin, "language", v_keymap, got)
        if "username" in got and "password_hash" in got:
            out["admin"] = got
        else:
            if "username" not in admin or "password_hash" not in admin:
                errors.append("admin needs both username and password_hash")
            errors.append("no admin is created: the setup page stays for that")

    if "notifications" in data:
        out["notifications"] = v_list(v_notification)(data["notifications"], errors, "notifications")
    hub = group("hub", ("repositories",))
    if "repositories" in hub:
        out["repositories"] = v_list(v_url)(hub["repositories"], errors, "hub.repositories")
    if "plugins" in data:
        out["plugins"] = v_list(v_plugin)(data["plugins"], errors, "plugins")
    services = group("services", SERVICES)
    for name in SERVICES:
        one(services, name, lambda v, n=name: flag(v, "services." + n), out.setdefault("services", {}), name)
    if not out.get("services"):
        out.pop("services", None)
    return out, errors


KNOWN = ("version", "hostname", "timezone", "keymap", "network", "root", "admin", "notifications",
         "hub", "plugins", "services", "list_disks", "apply_to_configured_system")


def sanitize(settings):
    """The file as kept after use, built from what validate() accepted: an unknown or refused field is
    not in it. Password hashes are removed, and of a notification only name and enabled stay."""
    out = {k: settings[k] for k in ("hostname", "timezone", "keymap", "network", "list_disks",
                                    "apply_to_configured_system", "plugins", "services") if k in settings}
    root = {}
    if "ssh_keys" in settings:
        root["ssh_keys"] = settings["ssh_keys"]
    if "root_hash" in settings:
        root["password_hash"] = REMOVED
    if root:
        out["root"] = root
    if "admin" in settings:
        out["admin"] = dict(settings["admin"], password_hash=REMOVED)
    if "notifications" in settings:
        out["notifications"] = [{k: n[k] for k in ("name", "enabled") if k in n} for n in settings["notifications"]]
    if "repositories" in settings:
        out["hub"] = {"repositories": settings["repositories"]}
    return out


# ---------------------------------------------------------------- small helpers

def read(path, default=None):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return default


def write(path, content, mode=0o600):
    """Atomic as far as the file system allows: a whole new file, then renamed."""
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def write_json(path, value):
    write(path, json.dumps(value, indent=2) + "\n")


def remove(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def run(args, stdin=None, timeout=120):
    p = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout + p.stderr).strip()


def must(args, stdin=None, timeout=120):
    rc, out = run(args, stdin, timeout)
    if rc != 0:
        raise Bad("%s failed (%d): %s" % (args[0], rc, out[-300:]))
    return out


# ---------------------------------------------------------------- MOS's API

class Gone(Bad):
    """The API stopped answering (a shutdown, a crash): nothing is marked as tried, the next start goes on."""


class Unix(http.client.HTTPConnection):
    def __init__(self, timeout):
        super().__init__("localhost", timeout=timeout)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


class Api:
    token = None

    def call(self, method, path, body=None, timeout=90):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        for _ in range(5):
            c = Unix(timeout)
            try:
                c.request(method, "/api/v1/" + path, None if body is None else json.dumps(body), headers)
                r = c.getresponse()
                raw = r.read().decode("utf-8", "replace")
            except OSError as e:
                raise Gone("MOS's API did not answer %s %s: %s" % (method, path, e))
            finally:
                c.close()
            if r.status != 429:  # MOS allows 20 calls a second
                break
            time.sleep(1.5)
        try:
            data = json.loads(raw) if raw else None
        except ValueError:
            data = raw
        if r.status >= 300:
            why = data.get("error") if isinstance(data, dict) else str(data)[:200]
            raise Bad("MOS refused %s %s (%d): %s" % (method, path, r.status, why))
        return data

    def wait(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if os.path.exists(SOCKET) and os.path.exists(API_DIR + "/token"):
                try:
                    self.call("GET", "auth/firstsetup", timeout=10)
                    return True
                except Bad:
                    pass
            time.sleep(2)
        return False


def users():
    try:
        v = json.loads(read(API_DIR + "/users.json", "") or "[]")
    except ValueError:
        return []
    return v if isinstance(v, list) else []


def boot_token():
    return (read(API_DIR + "/token", "") or "").strip()


def configured():
    """MOS counts as set up when a user exists or the one-time setup token has been used up."""
    return bool(users()) or (os.path.exists(API_DIR + "/token") and not boot_token())


def admin_jwt():
    """For a system that is already set up: a ten minute token of an existing admin, signed with
    MOS's own key. Root on the stick can do this anyway."""
    env = dict(line.split("=", 1) for line in (read(API_DIR + "/env", "") or "").splitlines() if "=" in line)
    admin = next((u for u in users() if u.get("role") == "admin"), None)
    if not admin or not env.get("JWT_SECRET"):
        return None
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    now = int(time.time())
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64(json.dumps({"id": admin["id"], "username": admin["username"], "role": "admin",
                           "iat": now, "exp": now + 1800}).encode())
    sig = hmac.new(env["JWT_SECRET"].strip().encode(), (head + "." + body).encode(), hashlib.sha256)
    return "%s.%s.%s" % (head, body, b64(sig.digest()))


# ---------------------------------------------------------------- network

def mac_of(name):
    return (read(os.path.join(SYSNET, name, "address"), "") or "").strip().lower()


def wired():
    """Physical wired ports: name -> (MAC, has a link)."""
    out = {}
    for path in sorted(glob.glob(SYSNET + "/*")):
        name = os.path.basename(path)
        if not os.path.exists(path + "/device") or os.path.exists(path + "/wireless"):
            continue
        if (read(path + "/type", "") or "").strip() != "1":
            continue
        try:
            link = (read(path + "/carrier", "0") or "0").strip() == "1"
        except OSError:  # the port is down: the kernel cannot tell
            link = False
        out[name] = (mac_of(name), link)
    return out


def default_route_devs():
    rc, out = run(["ip", "-4", "-o", "route", "show", "default"])
    return re.findall(r"\bdev (\S+)", out) if rc == 0 else []


def choose_port(want, wait_seconds=30):
    ports = wired()
    listing = ", ".join("%s (%s%s)" % (n, m, ", link" if l else ", no link") for n, (m, l) in ports.items()) or "none"
    if want != "auto":
        for name, (mac, _) in ports.items():
            if want.lower() in (name.lower(), mac):
                return name, listing
        raise Bad("network.interface %s is not here. Wired ports found: %s" % (want, listing))
    for name in ports:
        if not ports[name][1]:
            run(["ip", "link", "set", name, "up"])
    end = time.time() + wait_seconds
    while True:
        ports = wired()
        linked = [n for n, (_, link) in ports.items() if link]
        if linked or time.time() >= end:
            break
        time.sleep(2)
    if not linked:
        raise Bad("no wired port has a link (cable?). Ports: %s" % listing)
    routed = default_route_devs()
    listing = ", ".join("%s (%s%s)" % (n, m, ", link" if l else ", no link") for n, (m, l) in ports.items())
    return next((n for n in linked if n in routed), linked[0]), listing


def target_entry(config, name, mac):
    """The network.json entry that carries the address of this port (itself, or its bridge or bond)."""
    entries = config.get("interfaces", [])
    entry = next((e for e in entries if mac and str(e.get("mac") or "").lower() == mac), None)
    entry = entry or next((e for e in entries if e.get("name") == name), None)
    if entry and entry.get("type") in ("bridged", "bonded"):
        parent = next((p for p in entries if p.get("type") in ("bridge", "bond")
                       and entry.get("name") in (p.get("interfaces") or [])), None)
        if parent:
            return parent
    if entry:
        return entry
    return {"mac": mac or None, "name": name, "label": None, "type": "ethernet", "mode": None,
            "interfaces": [], "ipv4": [], "ipv6": [], "vlans": [], "mtu": None, "hw_addr": None,
            "status": "enabled"}


def addresses(dev):
    rc, out = run(["ip", "-4", "-o", "addr", "show", "dev", dev])
    return [a for a in re.findall(r"inet (\S+)", out) if not a.startswith("169.254.")] if rc == 0 else []


def answers_ping(host, dev=None):
    args = ["ping", "-c", "1", "-W", "1"] + (["-I", dev] if dev else []) + [host]
    return run(args, timeout=10)[0] == 0


def reachable(dev, net, seconds=30):
    """True when the port has the wanted address and, if asked, the router is really there."""
    end = time.time() + seconds
    while time.time() < end:
        have = addresses(dev)
        if net["dhcp"]:
            if have:
                return True
        elif net["address"] in have:
            if net["check"] == "none":
                return True
            gw = net["gateway"]
            if answers_ping(gw, dev):
                return True
            # a router that ignores ping still answers address resolution
            rc, out = run(["ip", "neigh", "show", gw, "dev", dev])
            if rc == 0 and "lladdr" in out and "FAILED" not in out:
                return True
        time.sleep(2)
    # for the log: what was there when the test gave up
    for args in (["ip", "-4", "-o", "addr", "show", "dev", dev], ["ip", "route"], ["ip", "neigh", "show", "dev", dev]):
        print("network test: %s -> %s" % (" ".join(args), run(args)), flush=True)
    return False


# ---------------------------------------------------------------- applying

class Apply:
    def __init__(self, settings, problems, state):
        self.s, self.problems, self.state = settings, problems, state
        self.api = Api()

    # --- bookkeeping: what is done survives a power cut

    def note(self, step, text, ok=True):
        self.state["done"][step] = [ok, text]
        self.state["doing"] = None
        write_json(STATE, self.state)
        self.report()
        print("%s %s: %s" % ("ok " if ok else "NOT", step, text), flush=True)

    def report(self, head="Still being applied. If this stays, restart MOS: it goes on where it stopped."):
        lines = ["MOS answer file %s, %s" % (VERSION, datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                 head, ""]
        lines += ["%s  %s: %s" % ("done  " if ok else "FAILED", step, text)
                  for step, (ok, text) in self.state["done"].items()]
        if self.problems:
            lines += ["", "Problems in the file:"] + ["  " + p for p in self.problems]
        lines += ["", "Wired ports: " + ", ".join("%s %s" % (n, m) for n, (m, _) in wired().items())]
        ips = [a.split("/")[0] for n in glob.glob(SYSNET + "/*")
               if os.path.basename(n).startswith(("eth", "br", "en", "bond")) for a in addresses(os.path.basename(n))]
        if ips:
            lines.append("This server's address now: " + ", ".join(ips))
        write(RESULT, "\r\n".join(lines + self.state.get("disks", [])) + "\r\n")

    def step(self, name, wanted, fn):
        if not wanted or name in self.state["done"]:
            return
        self.state["doing"] = name
        write_json(STATE, self.state)
        try:
            self.note(name, fn())
        except Gone:
            raise
        except (Bad, OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError, AttributeError) as e:
            self.note(name, str(e) or type(e).__name__, ok=False)

    # --- the steps

    def ssh_keys(self):
        added = 0
        os.makedirs(SSH_DIR, mode=0o700, exist_ok=True)
        targets = [SSH_DIR]
        # /root/.ssh is normally a link to the folder on the stick; if not, write there too
        if os.path.isdir(ROOT_SSH) and os.path.realpath(ROOT_SSH) != os.path.realpath(SSH_DIR):
            targets.append(ROOT_SSH)
        elif not os.path.lexists(ROOT_SSH):
            os.symlink(SSH_DIR, ROOT_SSH)
        for folder in targets:
            path = folder + "/authorized_keys"
            have = (read(path, "") or "").splitlines()
            new = [k for k in dict.fromkeys(self.s["ssh_keys"]) if k not in have]
            if new:
                write(path, "\n".join(have + new) + "\n")
            added = max(added, len(new))
        return "%d SSH key(s) may log in as root (%d new)" % (len(self.s["ssh_keys"]), added)

    def root_password(self):
        value = self.s.get("root_hash") or self.s["admin"]["password_hash"]
        must(["chpasswd", "-e"], "root:%s\n" % value)
        os.makedirs(SYSTEM_DIR, exist_ok=True)
        for name in ("passwd", "shadow"):  # MOS restores these two at every start
            write(SYSTEM_DIR + "/" + name, read("/etc/" + name))
        if "root_hash" in self.s:
            return "root password set from root.password_hash"
        return "root had no password: it now has the same as %s (no root.password_hash in the file)" \
            % self.s["admin"]["username"]

    def system(self):
        body = {k: self.s[k] for k in ("hostname", "timezone", "keymap") if k in self.s}
        self.api.call("POST", "mos/settings/system", body)
        return ", ".join("%s %s" % kv for kv in body.items())

    def network(self):
        net = self.s["network"]
        name, listing = choose_port(net["interface"])
        mac = mac_of(name)
        before = read(NETWORK, "{}")
        entry = copy.deepcopy(target_entry(json.loads(before), name, mac))
        dev = entry["name"]
        if net["dhcp"]:
            new4 = [{"dhcp": True}]
            old4 = entry.get("ipv4") or []
            if len(old4) == 1 and old4[0].get("dhcp") is not False:
                return "%s (%s) takes its address from the router, as before" % (dev, mac)
        else:
            new4 = [{"dhcp": False, "address": net["address"], "dns": net["dns"]}]
            if "gateway" in net:
                new4[0]["gateway"] = net["gateway"]
            ip = net["address"].split("/")[0]
            if net["address"] not in addresses(dev) and answers_ping(ip):
                raise Bad("%s is already used by another device: network left as it was" % ip)
        entry["ipv4"] = new4
        write(NETBACKUP, before)
        self.state["network_changing"] = True
        write_json(STATE, self.state)
        # MOS itself takes the change back after 60 seconds unless it is confirmed
        self.api.call("POST", "mos/settings/network/interfaces", [entry], timeout=240)
        good = reachable(dev, net)
        try:
            self.api.call("POST", "mos/settings/network/apply" if good else "mos/settings/network/revert", {},
                          timeout=240)
        except Bad as e:
            if "No pending" not in str(e):
                if good:
                    raise
                write(NETWORK, before)
                run(["/etc/init.d/networking", "restart"], timeout=200)
        self.state["network_changing"] = False
        wanted = "address from the router" if net["dhcp"] else net["address"]
        if not good:
            if net["dhcp"]:
                why = "no address came"
            elif net["check"] == "none":
                why = "the address did not appear on the port"
            else:
                why = "the router %s did not answer" % net["gateway"]
            raise Bad("%s with %s: %s, so the previous network setting is back" % (dev, wanted, why))
        return "%s (%s): %s" % (dev, mac, wanted)

    def services(self):
        body = {k: {"enabled": v} for k, v in self.s["services"].items()}
        self.api.call("POST", "mos/settings/network/services", body, timeout=240)
        return ", ".join("%s %s" % (k, "on" if v else "off") for k, v in self.s["services"].items())

    def notifications(self):
        done, failed = [], []
        for provider in self.s["notifications"]:
            name = provider["name"]
            try:
                try:
                    self.api.call("POST", "mos/settings/notifications/providers", provider)
                except Bad as e:
                    if "(409)" not in str(e):
                        raise
                    self.api.call("PATCH", "mos/settings/notifications/providers/" + name,
                                  {k: v for k, v in provider.items() if k != "name"})
                done.append(name)
            except Gone:
                raise
            except Bad as e:
                failed.append("%s: %s" % (name, e))
        if failed:
            raise Bad("; ".join(failed) + ("; set: " + ", ".join(done) if done else ""))
        return "set: " + ", ".join(done)

    def repositories(self):
        have = self.api.call("GET", "mos/hub/repositories") or []
        new = [u for u in self.s["repositories"] if u not in have]
        if new:
            self.api.call("POST", "mos/hub/repositories", have + new)
        return "%d added, %d there already" % (len(new), len(self.s["repositories"]) - len(new))

    def plugins(self):
        # the network may have just changed, or be slow to come up
        for attempt in range(3):
            try:
                self.api.call("POST", "mos/hub/update", {}, timeout=600)
                break
            except Bad:
                if attempt == 2:
                    raise
                time.sleep(20)
        index = self.api.call("GET", "mos/hub/index?type=plugin&arch_filter=true")
        done, failed = [], []
        for want in self.s["plugins"]:
            try:
                done.append(self.install(want, index.get("results", [])))
            except Gone:
                raise
            except Bad as e:
                failed.append("%s: %s" % (want, e))
        if failed:
            raise Bad("; ".join(failed) + ("; installed: " + ", ".join(done) if done else ""))
        return "installed: " + ", ".join(done)

    def install(self, want, index):
        repo_name = lambda t: str(t.get("repository", "")).rstrip("/").split("/")[-1].lower()
        found = [t for t in index if repo_name(t) == want.lower()]
        if len({t["repository"].rstrip("/").lower() for t in found}) != 1:
            raise Bad("%s in the hub repositories (add its repository under hub.repositories)"
                      % ("not found" if not found else "found more than once"))
        template = found[0]
        name = re.sub(r"^mos-", "", template["repository"].rstrip("/").split("/")[-1])
        releases = self.api.call("POST", "mos/plugins/releases",
                                 {"repository": template["repository"], "refresh": True})
        if not releases.get("releases"):
            raise Bad("it has no release")
        tag = releases["releases"][0]["tag"]
        base = "%s/%s" % (PLUGINS, name)
        installed = lambda: (json.loads(read(base + "/template.json", "{}")).get("tag") == tag
                             and bool(glob.glob("%s/%s/*.deb" % (base, tag))))
        busy = lambda: bool(glob.glob("/tmp/plugin-install-*")) or os.path.exists("%s/%s/%s" % (PLUGIN_CACHE, name, tag))
        if installed():
            return "%s %s (was there)" % (name, tag)
        self.api.call("POST", "mos/plugins/install", {"template": template["files"]["template"], "tag": tag})
        end, start = time.time() + 600, time.time()
        while time.time() < end:
            time.sleep(3)
            if not busy() and time.time() - start > 9:
                if installed():
                    time.sleep(3)  # MOS runs the plugin's install function after the package
                    return "%s %s" % (name, tag)
                raise Bad("MOS could not install it (see Notifications in MOS)")
        raise Bad("still installing after 10 minutes")

    def list_disks(self):
        out = must(["lsblk", "-o", "NAME,SIZE,TYPE,FSTYPE,LABEL,UUID,MODEL,SERIAL"])
        self.state["disks"] = ["", "Disks and file systems found (nothing was mounted or changed):"] + out.splitlines()
        return "listed at the end of this file"

    def admin(self):
        want = self.s["admin"]
        name = want["username"]
        ours = self.state.get("admin_started") == name
        existing = next((u for u in users() if u.get("username") == name), None)
        if not existing:
            if users() and self.state["fresh"]:
                raise Bad("somebody has finished the setup page by hand: no second admin is made")
            self.state["admin_started"] = name
            write_json(STATE, self.state)
            body = {"username": name, "password": secrets.token_urlsafe(32), "role": "admin",
                    "language": want.get("language", "en"), "samba_user": False}
            self.api.call("POST", "auth/users", body)
        elif not ours and self.state["fresh"]:
            raise Bad("a user %s exists already and is left alone" % name)
        # MOS keeps users in memory, so the hash goes in while the API is stopped
        run(["/etc/init.d/api", "stop"])
        try:
            time.sleep(1)
            all_users = users()
            user = next((u for u in all_users if u.get("username") == name), None)
            if not user:
                raise Bad("MOS did not keep the new user")
            user["password"] = want["password_hash"]
            write(API_DIR + "/users.json", json.dumps(all_users, indent=2))
        finally:
            run(["/etc/init.d/api", "start"])
        if not self.api.wait(60):
            raise Gone("MOS's API did not come back after the password of %s was set" % name)
        if existing and not ours:
            return "%s existed: password replaced" % name
        return "%s can log in to the web pages (SMB access needs the password typed once: Users page)" % name

    def all(self):
        s = self.s
        self.step("ssh keys", s.get("ssh_keys"), self.ssh_keys)
        self.step("root password", s.get("root_hash") or (s.get("admin") and self.state["fresh"]), self.root_password)
        self.step("name and time zone", any(k in s for k in ("hostname", "timezone", "keymap")), self.system)
        self.step("network", s.get("network"), self.network)
        self.step("services", s.get("services"), self.services)
        self.step("notifications", s.get("notifications"), self.notifications)
        self.step("hub repositories", s.get("repositories"), self.repositories)
        self.step("plugins", s.get("plugins"), self.plugins)
        self.step("disks", s.get("list_disks"), self.list_disks)
        # last, because creating the first user ends the one-time setup token used above
        self.step("admin user", s.get("admin"), self.admin)


def restore_network(state):
    """A power cut before the new address was tested: the old setting goes back, whatever happens next."""
    old = read(NETBACKUP)
    if old is not None:
        write(NETWORK, old)
        run(["/etc/init.d/networking", "restart"], timeout=200)
    state["network_changing"] = False
    write_json(STATE, state)


def finish(job, head):
    write_json(APPLIED, sanitize(job.s))
    job.report(head)
    remove(ANSWERS)
    remove(NETBACKUP)
    remove(STATE)
    os.sync()


def apply():
    lock = open(LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0
    state = None
    try:
        state = json.loads(read(STATE, "") or "null")
    except ValueError:
        pass
    if isinstance(state, dict) and state.get("network_changing"):
        restore_network(state)
    raw = read(ANSWERS)
    if raw is None:
        remove(STATE)
        return 0
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        data = parse(raw)
    except Bad as e:
        write(RESULT, "%s\r\nNothing was applied: %s\r\nCorrect config/answers.json and restart MOS.\r\n" % (stamp, e))
        print(e)
        return 1
    settings, problems = validate(data)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    api = Api()
    if not api.wait(int(os.environ.get("ANSWERFILE_API_WAIT", "300"))):
        write(RESULT, "%s\r\nNothing was applied yet: MOS's API did not start. The next start tries again.\r\n" % stamp)
        print("API did not start")
        return 1
    known = isinstance(state, dict) and {"fresh", "done", "digest"} <= set(state)
    # the same file goes on after a power cut; a new or edited one needs the permission again
    if not known or state["digest"] != digest:
        if configured() and not settings.get("apply_to_configured_system"):
            half = known and state.get("admin_started") and "admin user" not in state["done"]
            write(RESULT, "%s\r\nNothing was applied: this MOS is already set up. If the file is meant for it, "
                  'add "apply_to_configured_system": true and restart. Otherwise delete config/answers.json '
                  "(it may hold password hashes).\r\n%s" % (stamp, (
                      "The run before was stopped while the admin %s was made: that password is not set yet, "
                      "so add the line.\r\n" % state["admin_started"]) if half else ""))
            print("refused: already set up")
            return 1
        if known:
            state.update(fresh=not configured(), done={}, digest=digest)
        else:
            state = {"fresh": not configured(), "done": {}, "digest": digest}
    job = Apply(settings, problems, state)
    job.api = api
    api.token = boot_token() or admin_jwt()
    if not api.token and not state.get("admin_started"):
        write(RESULT, "%s\r\nNothing was applied: MOS has no setup token and no admin user to act as.\r\n" % stamp)
        return 1
    try:
        job.all()
    except Gone as e:
        job.report("Interrupted: %s. Restart MOS: it goes on where it stopped." % e)
        print(e)
        return 1
    failed = [s for s, (ok, _) in state["done"].items() if not ok]
    head = "Applied. The file is not read again (kept without secrets as config/answers.applied.json)."
    if failed or problems:
        head = ("Applied with problems: %d step(s) failed, %d problem(s) in the file. The file is not read again; "
                'to correct, write a new config/answers.json with "apply_to_configured_system": true.'
                % (len(failed), len(problems)))
    finish(job, head)
    print(head)
    return 1 if failed or problems else 0


# ---------------------------------------------------------------- the maker (other computer)

class Folder:
    """A mounted stick."""

    def __init__(self, path):
        self.path = path
        if not (os.path.isdir(path + "/config") and os.path.exists(path + "/rootfs")):
            raise Bad("%s is not a MOS boot stick (no config folder and rootfs file)" % path)

    def get(self, name):
        try:
            with open(os.path.join(self.path, name), encoding="utf-8", errors="surrogateescape",
                      newline="") as f:
                return f.read()
        except FileNotFoundError:
            return None

    def put(self, name, content):
        full = os.path.join(self.path, name)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())


def fat_offset(path):
    """0 for a file system without partition table (the released image), else where the first
    partition of a GPT disk starts (a stick made by MOS's installer)."""
    with open(path, "rb") as f:
        head = f.read(1024)
        if head[512:520] != b"EFI PART":
            return 0
        entries = int.from_bytes(head[512 + 72:512 + 80], "little")
        f.seek(entries * 512 + 32)
        return int.from_bytes(f.read(8), "little") * 512


class Mtools:
    """A MOS image file or a FAT partition, changed with mtools: no mounting, no root for files."""

    def __init__(self, path):
        with open(path, "rb") as f:
            if f.read(6) == b"\xfd7zXZ\x00":
                raise Bad("%s is still compressed: xz -dk %s" % (path, path))
        offset = fat_offset(path)
        self.image = path + ("@@%d" % offset if offset else "")
        if not (self.exists("config") and self.exists("rootfs")):
            raise Bad("%s is not a MOS image or stick (FAT with a config folder and rootfs); "
                      "a stick installed with ext4, btrfs or xfs has to be mounted" % path)

    def tool(self, *args, check=True):
        try:
            p = subprocess.run([args[0], "-i", self.image] + list(args[1:]), capture_output=True,
                               env=dict(os.environ, MTOOLS_SKIP_CHECK="1"), timeout=300)
        except FileNotFoundError:
            raise Bad("this needs mtools (apt install mtools), or mount the stick and give the folder")
        if check and p.returncode != 0:
            raise Bad("%s: %s" % (args[0], p.stderr.decode(errors="replace").strip()))
        return p

    def exists(self, name):
        return self.tool("mdir", "-b", "::/" + name, check=False).returncode == 0

    def get(self, name):
        if not self.exists(name):
            return None
        return self.tool("mtype", "::/" + name).stdout.decode("utf-8", "surrogateescape")

    def put(self, name, content):
        parts = name.split("/")
        for i in range(1, len(parts)):
            folder = "/".join(parts[:i])
            if not self.exists(folder):
                self.tool("mmd", "::/" + folder)
        fd, tmp = tempfile.mkstemp()
        try:
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
                f.write(content)
            self.tool("mcopy", "-o", tmp, "::/" + name)
        finally:
            os.remove(tmp)


def with_hook(script):
    """The stick's post-start.sh with our line as the first command, so that an exit or exec in the
    person's own script cannot skip it. Every other line stays as it is."""
    if script is None:
        return "#!/bin/bash\n" + HOOK + "\n"
    lines = [line for line in script.split("\n")
             if not (line.startswith("if [ -f /boot/config/answers.json ]") and line.endswith(HOOK_MARK))]
    first = lines[0] if lines and lines[0].startswith("#!") else ""
    if first:
        words = first[2:].split()
        program = os.path.basename(words[0]) if words else ""
        if program == "env" and len(words) > 1:
            program = words[1]
        if program.rstrip("\r") not in ("sh", "bash", "dash", "ash", "zsh"):
            raise Bad("optional/scripts/post-start.sh on the stick is not a shell script (%s): the start "
                      "line cannot be added. Move your script aside and call it from a shell script" % first)
    if any(line.endswith("\r") for line in lines):
        raise Bad("optional/scripts/post-start.sh on the stick has Windows line ends, which MOS cannot "
                  "run: save it with Unix line ends first")
    at = 1 if first else 0
    return "\n".join(lines[:at] + [HOOK] + lines[at:]).rstrip("\n") + "\n"


def put(answers, target, device=False):
    raw = read(answers)
    if raw is None:
        raise Bad("no such file: " + answers)
    settings, problems = validate(parse(raw))
    if problems:
        raise Bad("the file has problems, nothing was written:\n  " + "\n  ".join(problems))
    if os.path.isdir(target):
        stick = Folder(target)
    else:
        if stat.S_ISBLK(os.stat(target).st_mode) and not device:
            raise Bad("%s is a device. Writing to a device is only done when you say so: add --device, "
                      "after checking that it is the MOS stick (lsblk)" % target)
        stick = Mtools(target)
    hook = with_hook(stick.get("optional/scripts/post-start.sh"))
    users_there = (stick.get("config/api/users.json") or "").strip() not in ("", "[]")
    if users_there and not settings.get("apply_to_configured_system"):
        raise Bad('this MOS is already set up; add "apply_to_configured_system": true if you mean it')
    with open(os.path.abspath(__file__), encoding="utf-8") as f:
        stick.put("optional/answers/answerfile.py", f.read())
    stick.put("optional/scripts/post-start.sh", hook)
    stick.put("config/answers.json", raw.replace("\r\n", "\n"))
    if stick.get("config/answers.json") != raw.replace("\r\n", "\n"):
        raise Bad("the file read back from the stick differs: do not use this stick")
    os.sync()
    print("Written to %s: config/answers.json, optional/answers/answerfile.py, optional/scripts/post-start.sh" % target)
    print("It is applied at the first start; read config/answers-result.txt afterwards.")


def main(argv):
    cmd, args = (argv[0], argv[1:]) if argv else ("help", [])
    try:
        if cmd == "apply" and not args:
            return apply()
        if cmd == "check" and len(args) == 1:
            raw = read(args[0])
            if raw is None:
                raise Bad("no such file: " + args[0])
            settings, problems = validate(parse(raw))
            print("\n".join(problems) if problems else "No problems.")
            print("Would be set: " + (", ".join(settings) or "nothing"))
            return 1 if problems else 0
        if cmd == "put" and len(args) >= 2:
            device = "--device" in args
            args = [a for a in args if a != "--device"]
            if len(args) == 2:
                put(args[0], args[1], device)
                return 0
        if cmd == "example" and not args:
            print(EXAMPLE, end="")
            return 0
        if cmd == "fields" and not args:
            for name, example, why in FIELDS:
                print("%s\n  example: %s\n  %s\n" % (name, example, why))
            return 0
    except (Bad, OSError) as e:
        print(e, file=sys.stderr)
        return 1
    print(__doc__ + "\nOther commands: example (a file to start from), fields (every field with its reason).")
    return 0 if cmd in ("help", "-h", "--help") else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
