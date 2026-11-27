import tempfile
import unittest
from ipaddress import IPv4Interface
from pathlib import Path
from unittest.mock import Mock, patch

from app import create_app
from run_lan import lan_interface, main


class BoardTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.app = create_app({
            "TESTING": True,
            "DATABASE": str(Path(temp.name) / "test.sqlite3"),
            "PUBLIC_READ": True,
            "SESSION_COOKIE_SECURE": False,
        })

    def submit(self, client, path, **fields):
        with client.session_transaction() as session:
            fields["csrf"] = session["csrf"]
        return client.post(path, data=fields)

    def register(self, client, name):
        client.get("/register")
        self.assertEqual(self.submit(client, "/register", name=name, password="abc123").location, "/")
        with client.session_transaction() as session:
            self.assertIn("account_id", session)
        client.get("/")

    def test_public_board_and_guest_permissions(self):
        guest = self.app.test_client()
        self.assertEqual(guest.get("/").status_code, 200)
        self.assertEqual(guest.post("/posts").status_code, 400)
        self.assertEqual(self.submit(guest, "/posts", body="no").status_code, 403)
        self.assertEqual(self.submit(guest, "/guest").status_code, 302)
        guest.get("/")
        self.assertEqual(self.submit(guest, "/posts", body="<hello>").status_code, 302)
        self.assertEqual(self.submit(guest, "/posts/1/reply", body="reply").status_code, 302)
        board = self.app.test_client().get("/").text
        self.assertIn("访客-", board)
        self.assertIn("&lt;hello&gt;", board)
        self.assertIn("reply", board)
        self.assertEqual(guest.get("/messages").status_code, 403)
        self.assertEqual(guest.get("/messages/1").status_code, 403)
        self.assertEqual(self.submit(guest, "/messages/1", body="no").status_code, 403)

    def test_private_messages_visible_only_to_participants(self):
        alice, bob, other = (self.app.test_client() for _ in range(3))
        for client, name in ((alice, "小王"), (bob, "小李"), (other, "其他同事")):
            self.register(client, name)
        self.assertIn("小李", alice.get("/messages").text)
        self.assertEqual(self.submit(alice, "/messages/2", body="only to Bob").status_code, 302)
        self.assertIn("only to Bob", alice.get("/messages/2").text)
        self.assertIn("only to Bob", bob.get("/messages/1").text)
        self.assertNotIn("only to Bob", other.get("/messages/1").text)
        self.assertNotIn("only to Bob", other.get("/messages/2").text)
        self.assertNotIn("only to Bob", other.get("/").text)
        self.assertEqual(self.submit(bob, "/logout").status_code, 302)
        self.assertEqual(bob.get("/messages/1").status_code, 403)
        bob.get("/login")
        self.assertEqual(self.submit(
            bob, "/login", name="小李", password="abc123"
        ).status_code, 302)
        self.assertIn("only to Bob", bob.get("/messages/1").text)

    def test_registered_read_mode_disables_guest_entry(self):
        self.app.config["PUBLIC_READ"] = False
        client = self.app.test_client()
        self.assertEqual(client.get("/").location, "/login")
        self.assertNotIn("以访客身份进入", client.get("/login").text)
        self.assertEqual(self.submit(client, "/guest").status_code, 403)
        self.register(client, "小王")
        self.assertEqual(client.get("/").status_code, 200)

    def test_separate_pages_and_password_minimum(self):
        client = self.app.test_client()
        login = client.get("/login").text
        register = client.get("/register").text
        self.assertIn("<h1>登录</h1>", login)
        self.assertNotIn('autocomplete="new-password"', login)
        self.assertIn("<h1>注册</h1>", register)
        self.assertNotIn('autocomplete="current-password"', register)
        self.assertIn('minlength="6"', register)
        self.assertEqual(
            self.submit(client, "/register", name="小王", password="12345").location,
            "/register",
        )
        self.register(client, "小王")

    def test_lan_network_boundary(self):
        app = create_app({
            **self.app.config,
            "CLIENT_NETWORK": "192.168.7.0/24",
            "TRUSTED_HOSTS": ["192.168.7.3"],
            "LAN_DEMO": True,
        })
        client = app.test_client()
        url = "http://192.168.7.3:8080"
        same_network = client.get("/", base_url=url, environ_overrides={"REMOTE_ADDR": "192.168.7.4"})
        self.assertEqual(same_network.status_code, 200)
        self.assertIn("连接未加密", same_network.text)
        other_network = client.get("/", base_url=url, environ_overrides={"REMOTE_ADDR": "192.168.8.4"})
        self.assertEqual(other_network.status_code, 403)
        self.assertEqual(client.get(
            "/", environ_overrides={"REMOTE_ADDR": "192.168.7.4"}
        ).status_code, 400)


class LanLauncherTest(unittest.TestCase):
    @patch("run_lan.subprocess.run")
    def test_lan_address_detection_prefers_ethernet(self, run):
        run.return_value.stdout = (
            b'[{"IPAddress":"192.168.8.5","PrefixLength":24,"Kind":"wifi"},'
            b'{"IPAddress":"169.254.1.2","PrefixLength":16,"Kind":"ethernet"},'
            b'{"IPAddress":"192.168.7.3","PrefixLength":24,"Kind":"ethernet"}]'
        )
        self.assertEqual(lan_interface(), IPv4Interface("192.168.7.3/24"))
        run.return_value.stdout = b'[{"IPAddress":"192.168.8.5","PrefixLength":24,"Kind":"wifi"}]'
        self.assertEqual(lan_interface(), IPv4Interface("192.168.8.5/24"))
        run.return_value.stdout = b"[]"
        with self.assertRaisesRegex(RuntimeError, "No active Ethernet or Wi-Fi"):
            lan_interface()

    @patch("run_lan.webbrowser.open")
    @patch("run_lan.create_server")
    @patch("run_lan.create_app")
    @patch("run_lan.lan_interface", return_value=IPv4Interface("192.168.7.3/24"))
    def test_lan_launcher_keeps_existing_lan_database(self, detect, app, server, browser):
        server.return_value = Mock()
        with patch("builtins.print"):
            main()
        self.assertEqual(app.call_args.args[0]["CLIENT_NETWORK"], "192.168.7.0/24")
        self.assertEqual(Path(app.call_args.args[0]["DATABASE"]).name, "wifi-demo.sqlite3")
        server.assert_called_once_with(app.return_value, host="192.168.7.3", port=8080)
        browser.assert_called_once_with("http://192.168.7.3:8080")
