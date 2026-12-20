"""Synthetic loopback checks. Do not access the OS event logs."""
import base64
import contextlib
import hashlib
from http.client import HTTPConnection
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from passbait_lib.demo import Simulation, BASE, preview
from passbait_lib import web


class Dashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.first = Simulation(BASE).data(BASE)
        cls.running = web.serve(cls.first)
        cls.site = cls.running.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.running.__exit__(None,None,None)

    def fetch(self, path, auth=True, method="GET", **headers):
        client = HTTPConnection("127.0.0.1", self.site.server_port,timeout=5)
        if auth:
            headers["Authorization"]="Bearer "+self.site.key
        try:
            client.request(method,path,headers=headers)
            response=client.getresponse()
            return response.status, response.headers, response.read()
        finally:
            client.close()

    def test_unauthenticated_shell_has_no_telemetry_or_key(self):
        self.assertEqual(self.site.server_address[0],"127.0.0.1")
        status, headers, page=self.fetch("/",False)
        self.assertEqual(status,200)
        self.assertEqual(headers["Cache-Control"],"no-store")
        self.assertEqual(headers["X-Frame-Options"],"DENY")
        self.assertNotIn(self.site.key.encode(),page)
        self.assertNotIn(b"invoice-viewer.exe",page)
        self.assertNotIn(b"Jordan",page)

    def test_read_only_and_rejects_unauthorized_requests(self):
        for path in ["/api/state", "/api/report"]:
            self.assertEqual(self.fetch(path,False)[0],401)
            self.assertEqual(self.fetch(path,False,Authorization="Bearer invalid")[0],401)
            self.assertEqual(self.fetch(path,method="POST")[0],501)
            for header in [{"Host":"example.invalid"},{"Origin":"https://example.invalid"},
                           {"Sec-Fetch-Site":"cross-site"}]:
                self.assertEqual(self.fetch(path,**header)[0],403)
        for path in ["/passbait.py","/../passbait.py","/passwords.csv","/api/state?key=wrong"]:
            self.assertEqual(self.fetch(path)[0],404)

    def test_authorized_update_and_export(self):
        sim=Simulation(BASE)
        self.site.publish(sim.data(BASE))
        code, headers, raw = self.fetch("/api/state")
        self.assertEqual(code,200)
        self.assertEqual(headers["Content-Type"],"application/json")
        self.assertNotIn("Access-Control-Allow-Origin",headers)
        self.assertEqual(len(json.loads(raw)["groups"]),15)
        sim.advance(BASE)
        self.site.publish(sim.data(BASE))
        self.assertEqual(len(json.loads(self.fetch("/api/state")[2])["groups"]),16)
        status,h,report=self.fetch("/api/report")
        self.assertEqual(status,200)
        self.assertIn("attachment",h["Content-Disposition"])
        self.assertIn(b'"mode":"sample-report"',report)
        self.assertIn(b"connect-src 'none'",report)
        self.assertNotIn(self.site.key.encode(),report)

    def test_dashboard_integrity_and_demo(self):
        demo=preview()
        saved=Path(__file__).resolve().parents[1]/"PassBait-Demo.html"
        page=web.page(demo)
        self.assertEqual(saved.read_text(encoding="utf-8"),page.decode())
        self.assertEqual({g["risk"] for g in demo["groups"]},{"High","Medium","Low"})
        self.assertTrue(any(g["count"]>1 for g in demo["groups"]))
        for data in [demo,web.HELLO,web.as_report(self.first)]:
            b=web.page(data)
            script=b.split(b'<script id="app">',1)[1].split(b'</script>',1)[0]
            digest=base64.b64encode(hashlib.sha256(script).digest())
            self.assertIn(b"script-src 'sha256-"+digest+b"'",b)
            self.assertNotIn(b'__INITIAL_STATE__',b)
            self.assertEqual(b.count(b"</script>"),2)

    def test_untrusted_event_fields_cannot_close_data_block(self):
        sample=Simulation(BASE).data(BASE)
        payload='</script><img src=x onerror=1>&\u2028'
        sample["groups"][0]["name"]=payload
        body=web.page(sample)
        self.assertNotIn(payload.encode(),body)
        self.assertEqual(body.count(b"</script>"),2)
        raw=body.split(b'id="initial">',1)[1].split(b"</script>",1)[0]
        self.assertEqual(json.loads(raw)["groups"][0]["name"],payload)

    def test_unique_reports(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(StringIO()):
            names=[web.save_report(Path(tmp), self.first) for _ in range(2)]
            self.assertEqual(len(set(names)),2)
            self.assertTrue(all(n.name.startswith("PassBait-") and n.is_file() for n in names))
