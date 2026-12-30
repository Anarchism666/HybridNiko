"""HybridNiko offline regression suite. Run with Python 3.10+."""
import base64
import contextlib
import hashlib
import io
import json
import os
import platform
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch, Mock
from urllib.parse import urlsplit, parse_qs

SCRIPT = Path(__file__).resolve().with_name("hybridniko.sh")
source = SCRIPT.read_text(encoding="utf-8").split("3<<'HYBRIDNIKO_PY'\n")[1].split("\nHYBRIDNIKO_PY")[0]
w = types.ModuleType("hybridniko")
with patch.object(sys, "argv", ["python", str(SCRIPT)]):
    exec(compile(source, "hybridniko.sh", "exec"), vars(w))


def sample():
    return dict(host="2001:db8::1", port=443, path="/edge/stream", mode="stream-one",
                sni="example.org", private="A" * 43, public="B" * 43,
                users={"main": w.new_user()}, exits={}, rules=[], dns=[], default="direct", bt=True)


class TestAgent(unittest.TestCase):
    def setUp(self):
        self.s = sample()
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        self.root = Path(st.enter_context(tempfile.TemporaryDirectory()))
        st.enter_context(patch.multiple(w, BASE=self.root / "agent", UNIT=self.root / "service",
                                        BBR_CONF=self.root / "sysctl.d" / "bbr.conf",
                                        BBR_MODULES=self.root / "modules-load.d" / "bbr.conf",
                                        BBR_BACKUP=self.root / "var" / "original.json",
                                        TCPX_BIN=self.root / "tcpx",
                                        CMD=self.root / "bin" / "hybridniko"))
        st.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def network_sim(self):
        live = {w.CC: "cubic", w.DISC: "fq_codel", w.AVAILABLE: "cubic reno bbr"}
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        st.enter_context(patch.object(w.shutil, "which", side_effect=lambda exe: exe if exe == "sysctl" else None))
        def emulate(argv, **kw):
            self.assertEqual(argv[0], "sysctl")
            if argv[1] == "-n":
                return Mock(returncode=0, stdout=live[argv[2]] + "\n")
            self.assertEqual(argv[1], "-w")
            k, v = argv[2].split("=")
            self.assertIn(k, w.BBR_DEFAULTS)
            live[k] = v
            return Mock(returncode=0)
        st.enter_context(patch.object(w.sp, "run", side_effect=emulate))
        return live

    def test_bbr_enable_repeat_restore(self):
        live = self.network_sim()
        original = live.copy()
        w.apply_bbr()
        self.assertEqual(live[w.CC], "bbr")
        self.assertEqual(live[w.DISC], "fq")
        self.assertIn("tcp_bbr", w.BBR_MODULES.read_text())
        self.assertIn(w.CC + " = bbr", w.BBR_CONF.read_text())
        saved = w.BBR_BACKUP.read_bytes()
        w.apply_bbr()
        self.assertEqual(w.BBR_BACKUP.read_bytes(), saved)
        w.restore_bbr()
        self.assertEqual(live, original)
        for path in (w.BBR_BACKUP, w.BBR_MODULES, w.BBR_CONF):
            self.assertFalse(path.exists())

    def test_bbr_unsupported_or_readonly(self):
        live = self.network_sim()
        live[w.AVAILABLE] = "cubic reno"
        self.assertRaises(ValueError, w.apply_bbr)
        self.assertFalse(w.BBR_BACKUP.exists())
        live[w.AVAILABLE] += " bbr"
        original = live.copy()
        write = w.write_net
        def fail_second(k, v):
            if k == w.CC and v == "bbr":
                raise OSError("read-only")
            write(k, v)
        with patch.object(w, "write_net", side_effect=fail_second):
            self.assertRaises(OSError, w.apply_bbr)
        self.assertEqual(live, original)
        self.assertFalse(w.BBR_BACKUP.exists())

    def test_bbr_storage_failure(self):
        live = self.network_sim()
        original = live.copy()
        atomic = w.atomic
        def interrupted(path, *args):
            if path == w.BBR_MODULES:
                raise OSError("disk full")
            atomic(path, *args)
        with patch.object(w, "atomic", side_effect=interrupted):
            self.assertRaises(OSError, w.apply_bbr)
        self.assertFalse(w.BBR_BACKUP.exists())
        self.assertFalse(w.BBR_CONF.exists())
        self.assertEqual(live, original)

    def test_bbr_no_takeover(self):
        live = self.network_sim()
        w.BBR_CONF.parent.mkdir()
        w.BBR_CONF.write_text("foreign config")
        self.assertRaises(ValueError, w.apply_bbr)
        self.assertEqual(w.BBR_CONF.read_text(), "foreign config")
        self.assertFalse(w.BBR_BACKUP.exists())
        w.BBR_CONF.unlink()
        live.update(w.BBR_DEFAULTS)
        w.apply_bbr()
        self.assertFalse(w.BBR_BACKUP.exists())

    def test_bbr_external_changes(self):
        live = self.network_sim()
        w.apply_bbr()
        live[w.CC] = "reno"
        self.assertRaises(ValueError, w.restore_bbr)
        self.assertEqual(live[w.CC], "reno")
        live[w.CC] = "bbr"
        w.BBR_CONF.write_text("changed")
        self.assertRaises(ValueError, w.restore_bbr)
        self.assertTrue(w.BBR_BACKUP.exists())
        self.assertEqual(w.BBR_CONF.read_text(), "changed")

    def test_bbr_confirmations(self):
        live = self.network_sim()
        with patch.object(w, "ask", side_effect=["n", "y", "n", "y"]):
            w.bbr_menu("enable")
            self.assertFalse(w.BBR_BACKUP.exists())
            w.bbr_menu("enable")
            w.bbr_menu("restore")
            self.assertEqual(live[w.CC], "bbr")
            w.bbr_menu("restore")
            self.assertEqual(live[w.CC], "cubic")

    def test_bbr_install_optional(self):
        with patch.object(w.sys.stdin, "isatty", return_value=True), \
                patch.object(w, "ask", side_effect=["n", "y"]), patch.object(w, "bbr_menu") as menu:
            w.offer_bbr()
            menu.assert_not_called()
            w.offer_bbr()
            menu.assert_called_once()

    def test_third_party_opt_in_and_pin(self):
        tmpdir = tempfile.TemporaryDirectory
        payload = b"#!/bin/bash\nexit 0\n"
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        def get(url, dest, limit):
            self.assertIn(w.TCPX_COMMIT + "/tcpx.sh", url)
            self.assertNotIn("/master/", url)
            dest.write(payload)
            return digest
        with patch.object(w.sys.stdin, "isatty", return_value=True), \
                patch.object(w.sys.stdout, "isatty", return_value=True), \
                patch.object(w.tempfile, "TemporaryDirectory", side_effect=lambda **kw: tmpdir(dir=self.root)), \
                patch.object(w, "ask", side_effect=["", "TCPX", "TCPX"]), \
                patch.object(w, "fetch", side_effect=get) as download, patch.object(w.sp, "run") as run:
            w.netspeed()
            download.assert_not_called()
            self.assertRaises(ValueError, w.netspeed)
            run.assert_not_called()
            with patch.object(w, "TCPX_HASH", digest):
                w.netspeed()
            self.assertEqual(run.call_count, 2)
            self.assertIn("-n", run.call_args_list[0].args[0])
            self.assertEqual(run.call_args_list[1].args[0][0], "/bin/bash")
            self.assertNotIn("BASH_ENV", run.call_args.kwargs["env"])
            self.assertFalse(Path(run.call_args.args[0][-1]).exists())

    def test_third_party_conflict(self):
        w.TCPX_BIN.write_text("other")
        with patch.object(w.sys.stdin, "isatty", return_value=True), \
                patch.object(w.sys.stdout, "isatty", return_value=True), \
                patch.object(w, "fetch") as download:
            self.assertRaises(ValueError, w.netspeed)
            download.assert_not_called()
        self.assertEqual(w.TCPX_BIN.read_text(), "other")

    def test_wrapper(self):
        raw = SCRIPT.read_bytes()
        self.assertTrue(raw.startswith(b"#!/bin/bash\n"))
        self.assertNotIn(b"\r", raw)
        self.assertEqual(raw.count(b"HYBRIDNIKO_PY"), 2)
        self.assertTrue(raw.endswith(b"\nHYBRIDNIKO_PY\n"))
        w.selftest()

    def test_share(self):
        s = self.s
        url = urlsplit(w.link(s, "main"))
        q = parse_qs(url.query)
        node = w.config(s)["inbounds"][0]
        cli = w.client(s, "main", 7890)["outbounds"][0]
        self.assertEqual(url.hostname, s["host"])
        self.assertEqual(url.username, node["settings"]["clients"][0]["id"])
        self.assertEqual(cli["settings"]["id"], url.username)
        self.assertNotIn("flow", q)
        self.assertNotIn(s["private"], url.geturl())
        self.assertEqual(q["sid"], node["streamSettings"]["realitySettings"]["shortIds"])
        self.assertEqual(q["path"][0], cli["streamSettings"]["xhttpSettings"]["path"])
        self.assertEqual(q["pbk"], [s["public"]])
        self.assertEqual(q["mode"], ["stream-one"])

    def test_yaml_exact_fields(self):
        s = self.s
        s["host"] = "203.0.113.8"
        s["users"]["main"]["sid"] = "ab000000000001cd"
        expected = f"""  type: vless
  server: 203.0.113.8
  port: 443
  uuid: {s['users']['main']['id']}
  udp: true
  tls: true
  network: xhttp
  client-fingerprint: chrome
  servername: example.org
  xhttp-opts:
    path: /edge/stream
    host: example.org
  reality-opts:
    public-key: {s['public']}
    short-id: ab000000000001cd
    support-x25519mlkem768: true
"""
        for mode in w.MODES:
            s["mode"] = mode
            self.assertEqual(w.mihomo_yaml(s, "main"), expected)
        self.assertRaises(ValueError, w.mihomo_yaml, s, "missing")

    def test_yaml_credential_isolation(self):
        s = self.s
        s["users"]["other"] = w.new_user()
        main = w.mihomo_yaml(s, "main")
        self.assertNotIn(s["private"], main)
        self.assertNotIn(s["users"]["other"]["id"], main)
        self.assertNotIn(s["users"]["other"]["sid"], main)
        self.assertEqual(main, w.mihomo_yaml(s, "main"))
        before = dict(s["users"]["main"])
        with patch.object(w, "ask", side_effect=["3", "1", "main"]):
            w.account_menu(s)
        for k in ("id", "sid"):
            self.assertNotEqual(before[k], s["users"]["main"][k])
        self.assertNotEqual(main, w.mihomo_yaml(s, "main"))
        self.assertIn(s["public"], w.mihomo_yaml(s, "main"))

    def test_yaml_file_per_user(self):
        s = self.s
        s["users"]["other"] = w.new_user()
        s["users"]["other"]["sid"] = "0000000000000021"
        self.assertIn('short-id: "0000000000000021"', w.mihomo_yaml(s, "other"))
        folder = self.root / "exports"
        save = w.save_yaml
        with patch.object(w, "save_yaml", lambda doc, user: save(doc, user, folder)):
            with patch.object(w, "ask", return_value="2"):
                w.yaml_menu(s)
        self.assertEqual(len(list(folder.glob("*.yaml"))), 2)
        for user in s["users"]:
            path, = folder.glob(f"user-{user}-*.yaml")
            self.assertEqual(path.read_bytes(), w.mihomo_yaml(s, user).encode())
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertRaises(ValueError, save, "x", "../bad", folder)

    def test_upgrade_preserves_active_state(self):
        self.simulated()
        w.install()
        old = w.UNIT.read_bytes()
        original = w.state(w.slots()[0])
        w.CMD.write_bytes(b"#!/bin/bash\n# HybridNiko | older\n")
        w.ctl.reset_mock()
        w.upgrade_manager()
        self.assertEqual(w.CMD.read_bytes(), SCRIPT.read_bytes())
        self.assertEqual(w.UNIT.read_bytes(), old)
        self.assertEqual(w.state(w.slots()[0]), original)
        w.ctl.assert_not_called()

    def test_x25519(self):
        for key in ["Public key", "Password", "Password (PublicKey)"]:
            out = f"PrivateKey: {'a'*43}\n{key}: {'b'*43}\nHash32: {'c'*43}"
            self.assertEqual(w.keypair(out)["public"], "b"*43)
        self.assertRaises(ValueError, w.keypair, "error")

    def test_inputs(self):
        for fn, val in [(w.name, "../bob"), (w.host, "a;id.com"), (w.number, 65536),
                        (w.number, 0), (w.domain, "1.2.3.4"), (w.x_path, "/../a"),
                        (w.host, "https://example.com"), (w.x_path, "/test?q")]:
            self.assertRaises(ValueError, fn, val)
        self.assertEqual(w.pattern("Example.com", "domain"), "domain:example.com")
        self.assertEqual(w.pattern("geoip:us", "ip"), "geoip:us")
        self.assertEqual(w.pattern("::/0", "ip"), "::/0")
        self.assertRaises(ValueError, w.pattern, "1.2.3.4/16", "ip")

    def test_route_order(self):
        s = self.s
        with patch.object(w, "ask", side_effect=["1", "1", "geosite:youtube", "main", "3"]):
            w.route_menu(s)
        with patch.object(w, "ask", side_effect=["1", "2", "192.0.2.0/24", "", "4"]):
            w.route_menu(s)
        with patch.object(w, "ask", side_effect=["3", "2", "1"]):
            w.route_menu(s)
        rs = w.config(s)["routing"]["rules"]
        self.assertEqual(rs[-3]["outboundTag"], "block")
        self.assertEqual(rs[-2]["user"], ["main@hybridniko.local"])
        self.assertEqual(rs[-2]["outboundTag"], "ipv6")
        self.assertEqual(rs[-1]["outboundTag"], "direct")
        s["users"] = {"other": w.new_user()}
        self.assertRaises(ValueError, w.config, s)

    def test_dns_socks_sni(self):
        s = self.s
        for values in (["7", "test", "127.0.0.1", "9000", ""],
                       ["9", "edge", "1.1.1.1", "443"],
                       ["11", "example.org", "1.1.1.1"]):
            with patch.object(w, "ask", side_effect=values):
                w.route_menu(s)
        s["default"] = "test"
        with patch.object(w, "ask", side_effect=["10", "1"]):
            self.assertRaises(ValueError, w.route_menu, s)
        conf = w.config(s)
        self.assertEqual(conf["outbounds"][-2]["settings"], {"address": "127.0.0.1", "port": 9000})
        self.assertEqual(conf["outbounds"][-1]["settings"]["redirect"], "1.1.1.1:443")
        self.assertTrue(conf["dns"]["servers"][0]["finalQuery"])

    def test_wireguard(self):
        key = base64.b64encode(os.urandom(32)).decode()
        path = self.root / "wg.conf"
        path.write_text(f"""[Interface]
PrivateKey = {key}
Address = 10.1.1.1/32
Address = fd00::1/128
PostUp = ignored
[Peer]
PublicKey = {key}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = [2001:db8::1]:1234
""")
        obj = w.wg_settings(path, "1,2,3")
        self.assertEqual(obj["reserved"], [1, 2, 3])
        self.assertNotIn("PostUp", str(obj))
        self.assertTrue(obj["noKernelTun"])
        self.assertEqual(len(obj["address"]), 2)
        self.assertRaises(ValueError, w.wg_settings, path, "1,2,260")

    def test_users(self):
        s = self.s
        with patch.object(w, "ask", side_effect=["2", "1", "main"]):
            self.assertRaises(ValueError, w.account_menu, s)
        with patch.object(w, "ask", side_effect=["1", "new"]):
            w.account_menu(s)
        self.assertNotEqual(s["users"]["new"], s["users"]["main"])
        old = w.link(s, "new")
        with patch.object(w, "ask", side_effect=["3", "2", "new"]):
            w.account_menu(s)
        self.assertNotEqual(w.link(s, "new"), old)

    def test_integrity(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for f in list(w.FILES) + ["../outside"]:
                z.writestr(f, b"test")
        data = buf.getvalue()
        asset = "Xray-linux-64.zip"
        meta = {"tag_name": "v26.12.22", "assets": [{"name": asset,
            "browser_download_url": "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/" + asset,
            "digest": "sha256:" + "0"*64}]}
        def response(req, timeout):
            result = io.BytesIO(data if req.full_url.endswith(".zip") else json.dumps(meta).encode())
            result.geturl = lambda: req.full_url
            return result
        folder = self.root / "downloads"
        folder.mkdir()
        with patch.object(w, "urlopen", response), patch.object(platform, "machine", return_value="x86_64"):
            self.assertRaises(ValueError, w.download, folder)
            self.assertFalse(any(folder.iterdir()))
            meta["assets"][0]["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
            self.assertEqual(w.download(folder), "v26.12.22")
            self.assertFalse((self.root / "outside").exists())
            self.assertEqual(len(list(folder.iterdir())), 3)

    def simulated(self):
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        def fake_download(d):
            for f in w.FILES:
                (d / f).write_bytes(os.urandom(16))
            return "v26.12.22"
        for k in ("ctl", "test_file", "check_free", "check_target", "health", "preflight", "firewall", "show_link"):
            st.enter_context(patch.object(w, k, Mock()))
        st.enter_context(patch.object(w, "update_geo", return_value="bundled"))
        st.enter_context(patch.object(w, "imported_pair", return_value=None))
        st.enter_context(patch.object(w, "offer_bbr"))
        st.enter_context(patch.object(w, "active", return_value=True))
        st.enter_context(patch.object(w, "download", fake_download))
        st.enter_context(patch.object(w.sp, "check_output",
                         return_value="PrivateKey: " + "A"*43 + "\nPassword: " + "B"*43))
        st.enter_context(patch.object(w, "ask", side_effect=[
            "sample", "", "main", "203.0.113.2", "example.org", "y"]))

    def test_port_range_and_retry(self):
        self.assertEqual(w.ENTRY_PORTS, range(20000, 65536))
        with patch.object(w.secrets.SystemRandom, "sample", return_value=[20001, 20000, 65535]), \
                patch.object(w, "check_free", side_effect=[ValueError("busy"), None]) as check:
            self.assertEqual(w.random_entry_port(20001), 65535)
            self.assertEqual([call.args[0] for call in check.call_args_list], [20000, 65535])
        with patch.object(w, "check_free", side_effect=ValueError("busy")) as check:
            self.assertRaises(RuntimeError, w.random_entry_port)
            ports = [call.args[0] for call in check.call_args_list]
            self.assertEqual(len(set(ports)), 128)
            self.assertTrue(all(20000 <= p <= 65535 for p in ports))

    def test_loopback_collision(self):
        with w.socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            self.assertRaises(ValueError, w.check_free, port)

    def test_port_update(self):
        s = self.s
        with patch.object(w, "check_target"), patch.object(w, "random_entry_port", return_value=20000) as draw:
            with patch("builtins.input", side_effect=[""] * 5):
                w.endpoint(s)
            self.assertEqual(s["port"], 443)
            draw.assert_not_called()
            with patch("builtins.input", side_effect=["", "R", "", "", ""]):
                w.endpoint(s)
            draw.assert_called_once_with(443)
            self.assertEqual(s["port"], 20000)
            for bad in ("443", "433", "19999", "65536"):
                with patch("builtins.input", side_effect=["", bad]):
                    self.assertRaises(ValueError, w.endpoint, s)

    def test_random_port_propagation(self):
        self.simulated()
        w.install()
        s = w.state(w.slots()[0])
        port = s["port"]
        self.assertTrue(20000 <= port <= 65535)
        inbound = w.config(s)["inbounds"][0]
        self.assertEqual(inbound["port"], port)
        self.assertEqual(inbound["streamSettings"]["realitySettings"]["target"], "example.org:443")
        self.assertEqual(urlsplit(w.link(s, "main")).port, port)
        self.assertIn(f"  port: {port}\n", w.mihomo_yaml(s, "main"))
        self.assertEqual(w.client(s, "main", 1080)["outbounds"][0]["settings"]["port"], port)
        w.action("update")
        self.assertEqual(w.state(w.slots()[0])["port"], port)

    def test_first_install_defaults_and_history(self):
        self.simulated()
        w.ask.side_effect = ["dncc", "", "main", "203.0.113.3", "example.org:8443", "y"]
        w.install()
        first, _ = w.slots()
        s = w.state(first)
        self.assertEqual(s["path"], "/dnccxHTTP")
        self.assertTrue(1 <= s["policy"]["handshake"] <= 4)
        self.assertTrue(250 <= s["policy"]["connIdle"] <= 300)
        cfg = w.config(s)
        opts = cfg["inbounds"][0]["streamSettings"]["realitySettings"]
        self.assertEqual(opts["target"], "example.org:8443")
        self.assertEqual(opts["serverNames"], ["example.org"])
        self.assertEqual(opts["minClientVer"], "1.8.2")
        self.assertEqual(opts["maxTimeDiff"], 70000)
        self.assertEqual(opts["shortIds"], [s["users"]["main"]["sid"]])
        self.assertIn("domain:gstatic.com", s["rules"][0]["domain"])
        self.assertEqual(w.test_file.call_count, 2)
        w.ask.side_effect = ["y", "y"]
        w.action("reinstall")
        self.assertEqual(w.slots()[1], first)
        self.assertEqual(s, w.state(w.slots()[0]))
        self.assertEqual(w.update_geo.call_count, 1)
        w.ask.side_effect = ["y", "n"]
        saved = w.slots()
        self.assertRaises(ValueError, w.reinstall)
        self.assertEqual(saved, w.slots())
        self.assertEqual(len(list(w.BASE.iterdir())), 2)

    def test_reinstall_selective_changes(self):
        self.simulated()
        w.install()
        old = w.state(w.slots()[0])
        w.ask.side_effect = ["n", "next", "y", "n", "y", old["host"], "r",
                             "new.example.org:8443", "y", "y"]
        w.reinstall()
        new = w.state(w.slots()[0])
        self.assertEqual(new["path"], "/nextxHTTP")
        self.assertNotEqual(old["port"], new["port"])
        self.assertEqual(new["target_port"], 8443)
        for key in ("private", "public", "users", "policy", "rules"):
            self.assertEqual(old[key], new[key])

    def test_paths_uuid_and_target_retry(self):
        with patch.object(w, "ask", side_effect=["badws", "/dnccxHTTP", "", "/legacy"]):
            self.assertEqual(w.install_path(), "/dnccxHTTP")
            self.assertRegex(w.install_path(), r"^/[a-z]{4}xHTTP$")
            self.assertEqual(w.install_path("/legacy"), "/legacy")
        ident = w.new_user()["id"]
        with patch("builtins.input", side_effect=[ident, ""]):
            users = w.install_account()
            self.assertEqual(users[ident[:8]]["id"], ident)
        s = {"host": "2001:db8::1"}
        with patch.object(w, "ask", return_value=""), \
                patch.object(w, "check_target", side_effect=[OSError("unreachable"), None]) as check:
            w.choose_target(s)
        self.assertEqual(check.call_count, 2)
        self.assertIn(s["sni"], w.TARGETS)
        self.assertEqual(s["target_port"], 443)

    def test_address_fallback(self):
        with patch.object(w.shutil, "which", return_value="/usr/bin/curl"), \
                patch.object(w.sp, "run", side_effect=[Mock(stdout="ip=127.0.0.1\n"),
                                                     Mock(stdout="ip=2606:4700:4700::1111\n")]) as run:
            self.assertEqual(w.public_ip(), "2606:4700:4700::1111")
            self.assertIn("-4", run.call_args_list[0].args[0])
            self.assertIn("-6", run.call_args_list[1].args[0])

    def test_conditional_signature(self):
        s = self.s
        report = "Pinging with SNI\nTLS Post-Quantum key exchange: true (X25519MLKEM768)\nCertificate chain's total length: 3501 (certs count: 3)"
        self.assertTrue(w.pq_capable(report))
        self.assertFalse(w.pq_capable(report.replace("3501", "3500")))
        self.assertFalse(w.pq_capable(report.replace("X25519MLKEM768", "X25519")))
        self.assertFalse(w.pq_capable(report + "\nPinging with SNI\nHandshake failure"))
        seed, verify = "x"*43, "b"*2603
        with patch.object(w.sp, "check_output", side_effect=[report, f"Seed: {seed}\nVerify: {verify}\n", report]):
            w.configure_signature(self.root, s)
            w.configure_signature(self.root, s)
        cfg = w.config(s)["inbounds"][0]["streamSettings"]["realitySettings"]
        self.assertEqual(cfg["mldsa65Seed"], seed)
        self.assertEqual(parse_qs(urlsplit(w.link(s, "main")).query)["pqv"], [verify])
        self.assertNotIn(seed, w.link(s, "main"))
        doc = w.mihomo_yaml(s, "main")
        self.assertNotIn(seed, doc)
        self.assertNotIn(verify, doc)
        self.assertIn("support-x25519mlkem768: true", doc)
        with patch.object(w.sp, "check_output", return_value=""):
            self.assertRaises(ValueError, w.configure_signature, self.root, s)

    def test_geo_pair_integrity(self):
        repo = "Loyalsoldier/v2ray-rules-dat"
        files = {"geoip.dat": b"new-ips", "geosite.dat": b"new-domains"}
        meta = {"tag_name": "20261230", "assets": [
            dict(name=f, digest="sha256:" + hashlib.sha256(b).hexdigest(),
                 browser_download_url=f"https://github.com/{repo}/releases/download/20261230/{f}")
            for f, b in files.items()]}
        def fetch(url, out, limit):
            data = files.get(url.split("/")[-1], json.dumps(meta).encode())
            out.write(data)
            return "sha256:" + hashlib.sha256(data).hexdigest()
        for f in files:
            (self.root/f).write_bytes(b"bundled")
        with patch.object(w, "fetch", fetch):
            files["geosite.dat"] = b"corrupt"
            self.assertEqual(w.update_geo(self.root), "bundled")
            for f in files:
                self.assertEqual((self.root/f).read_bytes(), b"bundled")
            files["geosite.dat"] = b"new-domains"
            self.assertEqual(w.update_geo(self.root), "20261230")
            for f in files:
                self.assertEqual((self.root/f).read_bytes(), files[f])

    def test_ufw_choices(self):
        reply = Mock(stdout="Status: active\n21030/tcp  ALLOW  Anywhere\n21030/udp  ALLOW  Anywhere\n")
        with patch.object(w.shutil, "which", side_effect=lambda name: name), \
                patch.object(w, "ask", side_effect=["0", "1", "2"]), \
                patch.object(w.sp, "run", return_value=reply) as run:
            for count in (0, 1, 2):
                run.reset_mock()
                w.firewall(21030)
                allows = [call.args[0][2] for call in run.call_args_list if "allow" in call.args[0]]
                self.assertEqual(allows, ["21030/tcp", "21030/udp"][:count])

    def test_firewalld_scoped_changes(self):
        def reply(args, **kw):
            if "--get-default-zone" in args:
                return Mock(stdout="public\n")
            return Mock(returncode=0)
        with patch.object(w.shutil, "which", side_effect=lambda x: x if x == "firewall-cmd" else None), \
                patch.object(w, "ask", return_value="1"), patch.object(w.sp, "run", side_effect=reply) as run:
            w.firewall(21030)
            commands = [c.args[0] for c in run.call_args_list]
            self.assertIn(["firewall-cmd", "--zone=public", "--permanent", "--query-port=21030/tcp"], commands)
            self.assertNotIn("--reload", str(commands))


    def test_netfilter_requires_explicit_save(self):
        def reply(args, **kw):
            return Mock(returncode=0)
        with patch.object(w.shutil, "which", side_effect=lambda x: x if x in ("netfilter-persistent", "iptables") else None), \
                patch.object(w, "ask", side_effect=["1", "n", "2", "y"]), \
                patch.object(w.sp, "run", side_effect=reply) as run:
            w.firewall(21030)
            self.assertNotIn(["netfilter-persistent", "save"], [c.args[0] for c in run.call_args_list])
            w.firewall(21030)
            self.assertEqual(run.call_args.args[0], ["netfilter-persistent", "save"])

    def test_lifecycle(self):
        self.simulated()
        w.install()
        a, prev = w.slots()
        self.assertEqual(prev, "-")
        self.assertRaises(ValueError, w.install)
        user = w.state(a)["users"]
        w.action("update")
        b, prev = w.slots()
        self.assertEqual(a, prev)
        self.assertEqual(user, w.state(b)["users"])
        with patch.object(w, "ask", return_value="ROLLBACK"):
            w.action("rollback")
        self.assertEqual(w.slots(), (a, b))
        s = w.state(a)
        s["bt"] = False
        w.deploy(s)
        self.assertFalse((w.BASE / b).exists())
        self.assertFalse(w.state(w.slots()[0])["bt"])
        with patch.object(w, "ask", return_value="DELETE"):
            w.uninstall()
        self.assertFalse(any(p.exists() for p in (w.CMD, w.BASE, w.UNIT)))

    def test_failed_initial_start(self):
        self.simulated()
        w.health.side_effect = RuntimeError("simulated")
        self.assertRaises(RuntimeError, w.install)
        self.assertFalse(any(p.exists() for p in (w.CMD, w.BASE, w.UNIT)))

    def test_auto_rollback(self):
        self.simulated()
        w.install()
        old = w.UNIT.read_bytes()
        w.health.side_effect = [RuntimeError("simulated"), None]
        self.assertRaises(RuntimeError, w.action, "update")
        self.assertEqual(old, w.UNIT.read_bytes())
        self.assertEqual(len(list(w.BASE.iterdir())), 1)
        w.test_file.side_effect = RuntimeError("invalid config")
        self.assertRaises(RuntimeError, w.action, "update")
        self.assertEqual(old, w.UNIT.read_bytes())

    def test_collision(self):
        self.simulated()
        w.CMD.parent.mkdir()
        w.CMD.write_text("unrelated")
        self.assertRaises(ValueError, w.install)
        self.assertEqual(w.CMD.read_text(), "unrelated")


def verify_core(binary):
    """Optional: use an existing Xray binary to parse both ends without starting services."""
    binary = Path(binary).resolve(strict=True)
    if binary.name != "xray":
        raise ValueError("Expected a Linux xray executable")
    s = sample()
    s.update(target_port=8443, policy={"handshake": 3, "connIdle": 276})
    s.update(w.keypair(w.sp.check_output([str(binary), "x25519"], text=True, timeout=15)))
    s["exits"]["local"] = {"protocol": "socks", "tag": "local",
                           "settings": {"address": "127.0.0.1", "port": 1080}}
    s["rules"].append({"domain": ["domain:example.org"], "outboundTag": "local",
                       "user": ["main@hybridniko.local"]})
    s["dns"].append({"address": "1.1.1.1", "domains": ["domain:example.org"],
                     "skipFallback": True, "finalQuery": True})
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.json"
        w.write_json(path, w.config(s))
        w.test_file(binary.parent, path)
        s["signature"] = dict(line.split(": ", 1) for line in
                              w.sp.check_output([str(binary), "mldsa65"], text=True,
                                                timeout=15).splitlines() if ": " in line)
        w.write_json(path, w.config(s))
        w.test_file(binary.parent, path)
        for mode in w.MODES:
            s["mode"] = mode
            w.write_json(path, w.client(s, "main", 17892))
            w.test_file(binary.parent, path)
    print("Xray configuration checks passed.")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--core":
        verify_core(sys.argv[2])
        sys.argv = sys.argv[:1]
    unittest.main(verbosity=2)
