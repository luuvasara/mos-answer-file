import base64, copy, fcntl, hashlib, io, json, os, shutil, signal, subprocess, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import answerfile as a

BCRYPT = "$2b$10$" + "a" * 53
SHA512 = "$6$saltsalt$" + "b" * 86
_name = b"ssh-ed25519"
KEY = "ssh-ed25519 " + base64.b64encode(len(_name).to_bytes(4, "big") + _name + (32).to_bytes(4, "big") + b"k" * 32).decode() + " me@pc"


def check(**data):
    return a.validate(data)


class Parse(unittest.TestCase):
    def test_comments_bom_windows(self):
        self.assertEqual(a.parse('\ufeff// hello\r\n{\r\n  // x\r\n  "hostname": "t//x"\r\n}\r\n'), {"hostname": "t//x"})

    def test_syntax_error_names_the_line(self):
        with self.assertRaisesRegex(a.Bad, "line 3"):
            a.parse('{\n // c\n "a": ,\n}')

    def test_not_an_object(self):
        self.assertRaises(a.Bad, a.parse, "[1]")


class Rules(unittest.TestCase):
    def test_full_file(self):
        out, errors = check(hostname="nas", timezone="Europe/Berlin", keymap="de",
                            network={"address": "192.168.1.10/24", "gateway": "192.168.1.1", "dns": ["192.168.1.1"]},
                            root={"ssh_keys": [KEY], "password_hash": SHA512},
                            admin={"username": "anna", "password_hash": BCRYPT},
                            notifications=[{"name": "ntfy", "enabled": True, "url": "https://ntfy.sh/x"}],
                            hub={"repositories": ["https://github.com/luuvasara/mos-templates/"]},
                            plugins=["mos-userscripts"], services={"samba": False}, list_disks=True)
        self.assertEqual(errors, [])
        self.assertEqual(out["network"]["dhcp"], False)
        self.assertEqual(out["network"]["interface"], "auto")
        self.assertEqual(out["repositories"], ["https://github.com/luuvasara/mos-templates"])
        self.assertEqual(out["services"], {"samba": False})

    def test_unknown_field_is_named_and_the_rest_kept(self):
        out, errors = check(hostname="nas", hostnmae="x", root={"sshkeys": []})
        self.assertEqual(out["hostname"], "nas")
        self.assertIn("unknown field hostnmae (ignored)", errors)
        self.assertIn("unknown field root.sshkeys (ignored)", errors)

    def test_clear_text_password_refused_with_command_and_not_echoed(self):
        for admin in ({"username": "anna", "password": "Secr3t!x"}, {"username": "anna", "password_hash": "Secr3t!x"}):
            out, errors = check(admin=admin, root={"password": "Secr3t!x"})
            text = " ".join(errors)
            self.assertNotIn("admin", out)
            self.assertNotIn("Secr3t", text)
            self.assertIn("clear-text password is refused", text)
            self.assertIn("mkpasswd -m bcrypt", text)
            self.assertIn("openssl passwd -6", text)

    def test_admin_hash_must_be_bcrypt(self):
        out, errors = check(admin={"username": "anna", "password_hash": SHA512})
        self.assertNotIn("admin", out)
        self.assertTrue(errors)
        for prefix in ("$2a$", "$2y$"):
            self.assertIn("admin", check(admin={"username": "anna", "password_hash": prefix + BCRYPT[4:]})[0])

    def test_bad_values(self):
        for data in ({"hostname": "a b"}, {"hostname": "x" * 64}, {"timezone": "../../etc/passwd"},
                     {"timezone": "Europe/Nowhere_at_all"}, {"admin": {"username": "root", "password_hash": BCRYPT}},
                     {"root": {"ssh_keys": ["ssh-ed25519 AAAA"]}}, {"root": {"ssh_keys": [KEY[:40]]}},
                     {"root": {"ssh_keys": ["-----BEGIN OPENSSH PRIVATE KEY-----"]}},
                     {"root": {"password_hash": "$1$abc$def"}}, {"plugins": ["../x"]}, {"plugins": "mos-mover"},
                     {"hub": {"repositories": ["https://user:pw@github.com/a/b"]}},
                     {"notifications": [{"name": "email"}]}, {"notifications": [{"name": "x", "secret": 1}]},
                     {"services": {"ssh": "yes"}}, {"list_disks": "yes"}):
            if "timezone" in data and "Nowhere" in data["timezone"] and not os.path.isdir("/usr/share/zoneinfo"):
                continue
            with self.subTest(data=data):
                self.assertTrue(check(**data)[1])

    def test_network_mistakes(self):
        for net in ({"address": "192.168.1.10"}, {"address": "192.168.1.0/24", "gateway": "192.168.1.1"},
                    {"address": "192.168.1.10/24"}, {"address": "192.168.1.10/24", "gateway": "10.0.0.1"},
                    {"address": "192.168.1.10/24", "gateway": "192.168.1.10"}, {"dhcp": False},
                    {"dhcp": True, "address": "192.168.1.10/24"}, {"adress": "x"}, {"interface": "a b"}):
            with self.subTest(net=net):
                out, errors = check(network=net)
                self.assertNotIn("network", out)
                self.assertTrue(errors)
        self.assertIn("network", check(network={"address": "192.168.1.10/24", "check": "none"})[0])
        self.assertEqual(check(network={})[0]["network"], {"interface": "auto", "check": "gateway", "dhcp": True})

    def test_the_kept_file_holds_accepted_settings_only(self):
        out, _ = check(network={"api_key": "clear1"}, hub={"apikey": "clear2", "repositories": [BCRYPT]},
                       admin={"username": "anna", "password_hash": BCRYPT, "password": "clear3"},
                       root={"password_hash": SHA512, "ssh_keys": [KEY], "api_key": "clear4"},
                       hostname={"api_key": "clear5"}, keymap="de", password="clear6",
                       services={"samba": False, "api_key": "clear7"},
                       notifications=[{"name": "ntfy", "token": "tk_secret", "url": "https://x/hook/secret8",
                                       "headers": {"A": "secret9"}}])
        kept = a.sanitize(out)
        text = json.dumps(kept)
        for secret in (BCRYPT, SHA512, "clear", "tk_secret", "secret8", "secret9", "api"):
            self.assertNotIn(secret, text)
        self.assertEqual(kept["root"], {"ssh_keys": [KEY], "password_hash": a.REMOVED})
        self.assertEqual(kept["admin"], {"username": "anna", "password_hash": a.REMOVED})
        self.assertEqual(kept["notifications"], [{"name": "ntfy"}])
        self.assertEqual((kept["keymap"], kept["services"]), ("de", {"samba": False}))

    def test_every_field_is_documented_and_the_example_parses(self):
        names = [f[0] for f in a.FIELDS]
        for name in ("hostname", "network.gateway", "root.password_hash", "admin.password_hash", "plugins", "list_disks"):
            self.assertIn(name, names)
        readme = open(os.path.join(os.path.dirname(__file__), "..", "README.md")).read()
        for name, _, why in a.FIELDS:
            self.assertIn("`%s`" % name, readme)
        out, errors = a.validate(a.parse(a.EXAMPLE))
        self.assertEqual(out["hostname"], "nas")
        self.assertNotIn("admin", out)  # the placeholders must not work
        self.assertTrue(errors)


class Network(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.patch = mock.patch.object(a, "SYSNET", self.dir)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def port(self, name, mac, carrier="1", device=True, wireless=False):
        p = os.path.join(self.dir, name)
        os.makedirs(p)
        for key, value in (("address", mac), ("type", "1"), ("carrier", carrier)):
            open(os.path.join(p, key), "w").write(value + "\n")
        if device:
            os.mkdir(p + "/device")
        if wireless:
            os.mkdir(p + "/wireless")

    def test_auto_takes_the_port_with_a_link(self):
        self.port("enp1s0", "aa:00:00:00:00:01", carrier="0")
        self.port("enp2s0", "aa:00:00:00:00:02")
        self.port("docker0", "aa:00:00:00:00:03", device=False)
        self.port("wlan0", "aa:00:00:00:00:04", wireless=True)
        with mock.patch.object(a, "run", return_value=(0, "")):
            self.assertEqual(a.choose_port("auto", 0)[0], "enp2s0")
            self.assertEqual(a.choose_port("AA:00:00:00:00:01", 0)[0], "enp1s0")
            with self.assertRaisesRegex(a.Bad, "enp1s0.*enp2s0"):
                a.choose_port("eth7", 0)

    def test_auto_prefers_the_routed_port_and_fails_without_link(self):
        self.port("eth0", "aa:00:00:00:00:01")
        self.port("eth1", "aa:00:00:00:00:02")
        with mock.patch.object(a, "run", return_value=(0, "default via 1.1.1.1 dev eth1 ")):
            self.assertEqual(a.choose_port("auto", 0)[0], "eth1")
        for n in ("eth0", "eth1"):
            open(os.path.join(self.dir, n, "carrier"), "w").write("0\n")
        with mock.patch.object(a, "run", return_value=(0, "")):
            self.assertRaisesRegex(a.Bad, "no wired port has a link", a.choose_port, "auto", 0)

    def test_bridge_carries_the_address(self):
        conf = {"interfaces": [{"name": "eth0", "type": "bridged", "mac": "aa"},
                               {"name": "br0", "type": "bridge", "interfaces": ["eth0"]}]}
        self.assertEqual(a.target_entry(conf, "eth0", "aa")["name"], "br0")
        self.assertEqual(a.target_entry(conf, "eth9", "bb")["name"], "eth9")

    def test_reachable(self):
        net = {"dhcp": False, "address": "10.0.0.5/24", "gateway": "10.0.0.1", "check": "gateway"}

        def fake(ping, neigh):
            def run(args, *x, **y):
                if args[:3] == ["ip", "-4", "-o"]:
                    return 0, "2: eth0 inet 10.0.0.5/24 scope global eth0"
                if args[0] == "ping":
                    return ping, ""
                return 0, neigh
            return run
        for ping, neigh, want in ((0, "", True), (1, "10.0.0.1 lladdr aa:bb REACHABLE", True),
                                  (1, "10.0.0.1 FAILED", False), (1, "", False)):
            with mock.patch.object(a, "run", fake(ping, neigh)):
                self.assertEqual(a.reachable("eth0", net, 0.1), want)


def fake_stick(path):
    os.makedirs(path + "/config/api")
    os.makedirs(path + "/optional/scripts")
    open(path + "/rootfs", "w").close()


class Maker(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.stick = self.dir + "/stick"
        fake_stick(self.stick)
        self.answers = self.dir + "/answers.json"
        self.write({"hostname": "nas"})

    def write(self, data):
        open(self.answers, "w").write(json.dumps(data))

    def main(self, *args):
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()) as err:
            return a.main(list(args)), err.getvalue()

    def test_put_keeps_a_script_of_your_own_and_is_repeatable(self):
        script = self.stick + "/optional/scripts/post-start.sh"
        open(script, "w").write("#!/bin/bash\necho mine\n")
        self.assertEqual(self.main("put", self.answers, self.stick)[0], 0)
        self.assertEqual(self.main("put", self.answers, self.stick)[0], 0)
        text = open(script).read()
        self.assertIn("echo mine", text)
        self.assertEqual(text.count(a.HOOK_MARK), 1)
        self.assertTrue(os.path.exists(self.stick + "/optional/answers/answerfile.py"))
        self.assertEqual(json.load(open(self.stick + "/config/answers.json")), {"hostname": "nas"})

    def test_the_line_runs_even_when_your_script_ends_early(self):
        mine = "#!/bin/sh\n# caf\udce9\nexit 0\n"
        script = self.stick + "/optional/scripts/post-start.sh"
        open(script, "w", errors="surrogateescape", newline="").write(mine)
        self.assertEqual(self.main("put", self.answers, self.stick)[0], 0)
        lines = open(script, errors="surrogateescape", newline="").read().split("\n")
        self.assertEqual(lines[:2], ["#!/bin/sh", a.HOOK])
        del lines[1]
        self.assertEqual("\n".join(lines), mine)  # nothing else changed, not even a byte that is no UTF-8

    def test_a_line_at_the_end_from_before_moves_up(self):
        old = "#!/bin/bash\nexec true\n" + a.HOOK + "\n"
        self.assertEqual(a.with_hook(old), "#!/bin/bash\n" + a.HOOK + "\nexec true\n")

    def test_a_line_of_yours_that_names_the_tool_stays(self):
        mine = "touch /tmp/ready # mos-answer-file setup\n# mos-answer-file\n"
        self.assertEqual(a.with_hook("#!/bin/bash\n" + mine), "#!/bin/bash\n" + a.HOOK + "\n" + mine)

    def test_a_script_the_line_cannot_go_into_is_left_alone(self):
        script = self.stick + "/optional/scripts/post-start.sh"
        for mine, why in (("#!/usr/bin/env python3\nprint(1)\n", "not a shell script"),
                          ("#!/bin/bash\r\necho\r\n", "Windows line ends")):
            with self.subTest(why=why):
                open(script, "w", newline="").write(mine)
                rc, err = self.main("put", self.answers, self.stick)
                self.assertEqual(rc, 1)
                self.assertIn(why, err)
                self.assertEqual(open(script, newline="").read(), mine)
                self.assertFalse(os.path.exists(self.stick + "/config/answers.json"))

    def test_put_refuses_a_file_with_problems(self):
        self.write({"hostname": "nas", "admin": {"username": "a", "password": "clear"}})
        rc, err = self.main("put", self.answers, self.stick)
        self.assertEqual(rc, 1)
        self.assertIn("clear-text", err)
        self.assertFalse(os.path.exists(self.stick + "/config/answers.json"))

    def test_put_refuses_a_stick_that_is_set_up_or_no_stick(self):
        open(self.stick + "/config/api/users.json", "w").write('[{"id":"1"}]')
        self.assertIn("already set up", self.main("put", self.answers, self.stick)[1])
        self.write({"hostname": "nas", "apply_to_configured_system": True})
        self.assertEqual(self.main("put", self.answers, self.stick)[0], 0)
        self.assertIn("not a MOS boot stick", self.main("put", self.answers, self.dir)[1])

    def test_a_device_needs_the_word(self):
        with mock.patch("stat.S_ISBLK", return_value=True):
            rc, err = self.main("put", self.answers, self.answers)
        self.assertEqual(rc, 1)
        self.assertIn("--device", err)

    @unittest.skipUnless(shutil.which("mformat"), "mtools is not installed")
    def test_put_into_images_with_and_without_partition_table(self):
        for gpt in (False, True):
            with self.subTest(gpt=gpt):
                img = self.dir + "/img%d" % gpt
                with open(img, "wb") as f:
                    f.truncate(40 * 1024 * 1024)
                    if gpt:  # header and one partition entry, partition at sector 2048
                        f.seek(512); f.write(b"EFI PART")
                        f.seek(512 + 72); f.write((2).to_bytes(8, "little"))
                        f.seek(1024 + 32); f.write((2048).to_bytes(8, "little"))
                target = img + ("@@1048576" if gpt else "")
                for cmd in (["mformat", "-i", target, "-F" if False else "-v", "MOS", "-T", "70000", "::"],
                            ["mmd", "-i", target, "::/config"], ["mcopy", "-i", target, self.answers, "::/rootfs"]):
                    subprocess.run(cmd, check=True, env=dict(os.environ, MTOOLS_SKIP_CHECK="1"))
                self.assertEqual(self.main("put", self.answers, img), (0, ""))
                self.assertEqual(self.main("put", self.answers, img), (0, ""))
                stick = a.Mtools(img)
                self.assertEqual(json.loads(stick.get("config/answers.json")), {"hostname": "nas"})
                self.assertEqual(stick.get("optional/scripts/post-start.sh").count(a.HOOK_MARK), 1)


class Interrupted(unittest.TestCase):
    def test_an_api_that_goes_away_marks_nothing_as_tried(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with mock.patch.object(a, "STATE", d + "/state"), mock.patch.object(a, "RESULT", d + "/result"):
            job = a.Apply({}, [], {"fresh": True, "done": {}, "digest": "x"})

            def gone():
                raise a.Gone("shutting down")
            self.assertRaises(a.Gone, job.step, "plugins", True, gone)
            self.assertEqual(job.state["done"], {})


class Configured(unittest.TestCase):
    def test_token_and_users(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with mock.patch.object(a, "API_DIR", d):
            self.assertFalse(a.configured())
            open(d + "/token", "w").write("abc")
            open(d + "/users.json", "w").write("[]")
            self.assertFalse(a.configured())
            open(d + "/token", "w").write("")
            self.assertTrue(a.configured())
            open(d + "/token", "w").write("abc")
            open(d + "/users.json", "w").write('[{"id":"1","username":"x","role":"admin"}]')
            self.assertTrue(a.configured())
            open(d + "/env", "w").write("JWT_SECRET=k\n")
            self.assertEqual(a.admin_jwt().count("."), 2)


class Restart(unittest.TestCase):
    """apply() and the admin step with a stand-in for MOS."""

    def setUp(self):
        d = self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.calls = []
        paths = {"API_DIR": d, "STATE": d + "/state", "RESULT": d + "/result", "ANSWERS": d + "/answers",
                 "LOCK": d + "/lock", "APPLIED": d + "/applied", "NETWORK": d + "/network",
                 "NETBACKUP": d + "/network.before", "SYSNET": d + "/sysnet"}
        for name, value in paths.items():
            self.patch(a, name, value)
        self.patch(a, "run", lambda args, *x, **y: self.calls.append(args) or (0, ""))
        self.patch(a.Api, "wait", lambda *x: True)
        self.patch(a.Apply, "all", lambda job: self.calls.append("applied"))
        self.patch("sys.stdout", None, io.StringIO())

    def patch(self, target, name, value=None):
        p = mock.patch(target, value) if isinstance(target, str) else mock.patch.object(target, name, value)
        p.start()
        self.addCleanup(p.stop)

    def put(self, name, text):
        open(os.path.join(self.dir, name), "w").write(text)

    def set_up_after_a_cut(self, digest_of, **state):
        self.put("users.json", '[{"id":"1","username":"anna","role":"admin"}]')
        self.put("token", "")
        self.put("env", "JWT_SECRET=k\n")
        self.put("answers", '{"hostname": "edited"}')
        self.put("state", json.dumps(dict({"fresh": True, "done": {}, "digest":
                 hashlib.sha256(digest_of.encode()).hexdigest()}, **state)))

    def test_an_edited_file_needs_the_permission_again(self):
        self.set_up_after_a_cut("the file before", admin_started="anna")
        self.assertEqual(a.apply(), 1)
        self.assertNotIn("applied", self.calls)
        result = open(self.dir + "/result").read()
        self.assertIn("already set up", result)
        self.assertIn("admin anna", result)

    def test_an_edited_file_with_the_permission_may_make_another_admin(self):
        self.set_up_after_a_cut("the file before", admin_started="anna")
        self.put("answers", '{"hostname": "edited", "apply_to_configured_system": true}')
        seen = []
        self.patch(a.Apply, "all", lambda job: seen.append(job.state["fresh"]))
        self.assertEqual(a.apply(), 0)
        self.assertEqual(seen, [False])

    def test_the_same_file_goes_on_after_a_cut(self):
        self.set_up_after_a_cut('{"hostname": "edited"}')
        self.assertEqual(a.apply(), 0)
        self.assertIn("applied", self.calls)

    def test_an_untested_address_goes_back_even_when_the_edited_file_is_refused(self):
        self.put("network", "new")
        self.put("network.before", "old")
        self.set_up_after_a_cut("the file before", network_changing=True)
        self.assertEqual(a.apply(), 1)
        self.assertEqual(open(self.dir + "/network").read(), "old")
        self.assertIn(["/etc/init.d/networking", "restart"], self.calls)
        self.assertFalse(json.load(open(self.dir + "/state"))["network_changing"])

    def test_an_api_that_does_not_come_back_leaves_the_admin_step_open(self):
        self.patch(a.Api, "wait", lambda *x: False)
        self.patch(a.Api, "call", lambda *x, **y: self.put("users.json", '[{"id":"1","username":"anna"}]'))
        job = a.Apply({"admin": {"username": "anna", "password_hash": BCRYPT}}, [], {"fresh": True, "done": {}})
        self.assertRaises(a.Gone, job.step, "admin user", True, job.admin)
        self.assertEqual(job.state["done"], {})

    def test_a_missing_address_without_a_router_test_is_named(self):
        net = {"interface": "auto", "dhcp": False, "address": "10.0.0.5/24", "dns": [], "check": "none"}
        self.put("network", "{}")
        self.patch(a, "choose_port", lambda *x: ("eth0", ""))
        self.patch(a, "reachable", lambda *x: False)
        self.patch(a, "answers_ping", lambda *x: False)
        self.patch(a.Api, "call", lambda *x, **y: None)
        job = a.Apply({"network": net}, [], {"fresh": True, "done": {}})
        job.step("network", True, job.network)
        self.assertIn("did not appear on the port", job.state["done"]["network"][1])


class TestScripts(unittest.TestCase):
    here = os.path.dirname(os.path.abspath(__file__))

    def test_a_search_that_fails_is_no_pass(self):
        src = open(self.here + "/mos.sh").read()
        start = src.index("hasnt()")
        end = src.index("\n", start)
        if not src[start:end].rstrip().endswith("}"):
            end = src.index("\n}", start) + 2
        out = subprocess.run(["bash", "-c", 'ok() { echo PASS; }; ko() { echo FAIL; }\n' + src[start:end] +
                              '\nhasnt x secret /nonexistent/file 2>/dev/null'], capture_output=True, text=True)
        self.assertEqual(out.stdout, "FAIL\n")

    def locked(self, lock, command, env, seconds=1):
        with open(lock, "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            p = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
            try:
                self.assertRaises(subprocess.TimeoutExpired, p.wait, seconds)
            finally:
                if p.poll() is None:
                    os.killpg(p.pid, signal.SIGKILL)
                p.wait()

    def fake(self, d, name, text):
        os.makedirs(d + "/bin", exist_ok=True)
        open(d + "/bin/" + name, "w").write("#!/bin/sh\n" + text)
        os.chmod(d + "/bin/" + name, 0o755)
        return dict(os.environ, PATH=d + "/bin:" + os.environ["PATH"])

    def test_a_waiting_run_does_not_replace_the_copy_in_use(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(d + "/dir/repo")
        open(d + "/dir/repo/in-use", "w").close()
        env = self.fake(d, "ssh", 'shift; exec sh -c "$*"\n')
        env.update(HOST="somewhere", MOS_IMG="x", DIR=d + "/dir", LOCK=d + "/lock")
        self.locked(d + "/lock", ["sh", self.here + "/run.sh"], env)
        self.assertTrue(os.path.exists(d + "/dir/repo/in-use"))

    def test_one_run_at_a_time_on_a_docker_host(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.mkdir(d + "/repo")
        open(d + "/img", "w").close()
        env = self.fake(d, "docker", 'echo "$*" >>"%s/calls"; exit 1\n' % d)
        env.update(ANSWERFILE_TEST_LOCK=d + "/lock")
        self.locked(d + "/lock", ["sh", self.here + "/host.sh", d + "/repo", d + "/img"], env)
        self.assertFalse(os.path.exists(d + "/calls"))


if __name__ == "__main__":
    unittest.main()
