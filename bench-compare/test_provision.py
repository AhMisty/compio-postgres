"""用临时配置和证书核对专机重复部署的前置条件。"""

import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("bash"), "部署脚本运行在 Linux 的 Bash 中")
class ProvisionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        self.config = self.dir / "db.env"
        self.host = "10.0.0.10"
        self.peer = "10.0.0.11/32"
        self.port = "55432"
        self.secret = secrets.token_hex(12) + " ' \\ $"

    def check(self, script, *arguments):
        env = os.environ | {"FIXTURE_PASSWORD": self.secret}
        result = subprocess.run(["bash", "-euc", 'set -o pipefail; source "$1"; shift; ' + script,
                                 "test", str(HERE / "provision-checks.sh"), *map(str, arguments)],
                                env=env, capture_output=True, text=True, encoding="utf-8")
        self.assertNotIn(self.secret, result.stdout + result.stderr)
        return result

    def write_env(self):
        result = self.check("""printf 'CPG_HOST=%q\nCPG_PORT=%q\nCPG_USER=cpg\nCPG_DATABASE=postgres\nCPG_PASSWORD=%q\n' \
            "$2" "$3" "$FIXTURE_PASSWORD" > "$1" """, self.config, self.host, self.port)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.config.chmod(0o600)

    def state(self, peer=None, mode="1", name="pg.test"):
        return self.check('check_database_state "$@"', self.config, self.dir / "conf", self.dir / "hba",
                          self.dir / "tls", self.dir / "published-ca", self.host, self.port,
                          self.peer if peer is None else peer, mode, name)

    def test_endpoint_and_saved_credentials(self):
        for host, port, valid in [(self.host, self.port, True), ("172.31.1.2", "65535", True),
                                  ("172.32.1.2", "5432", False), (self.host, "65536", False),
                                  (self.host + "\n", self.port, False)]:
            with self.subTest(host=host, port=port):
                self.assertEqual(self.check('check_endpoint "$@"', host, port).returncode == 0, valid)
        for cpus, valid in [("0-29", True), ("0,2-7,9", True), ("", False), ("0-3\nExecStart=/bin/sh", False), ("0 1", False)]:
            with self.subTest(cpus=cpus):
                self.assertEqual(self.check('check_cpu_list "$@"', cpus).returncode == 0, valid)
        for mode, valid in [("on", True), ("off", True), ("local", True), ("remote_apply", True), ("on\nssl = off", False), ("invalid", False)]:
            with self.subTest(sync_commit=mode):
                self.assertEqual(self.check('check_sync_commit "$@"', mode).returncode == 0, valid)
        for flag, valid in [("0", True), ("1", True), ("", False), ("2", False), ("yes", False)]:
            with self.subTest(unix_local=flag):
                self.assertEqual(self.check('check_unix_local "$@"', flag).returncode == 0, valid)
        for ntp, valid in [("", True), ("ntp.example.com", True), ("10.0.0.1", True), ("ntp.local\nallow all", False), ("bad host", False)]:
            with self.subTest(ntp_server=ntp):
                self.assertEqual(self.check('check_ntp_server "$@"', ntp).returncode == 0, valid)
        self.write_env()
        before = self.config.read_bytes()
        ok = self.check('check_saved_env "$@"; [[ $password == "$FIXTURE_PASSWORD" ]]',
                        self.config, self.host, self.port, "database")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        for role in ("client", "database"):
            changed = self.check('check_saved_env "$@"', self.config, self.host, "5432", role)
            self.assertNotEqual(changed.returncode, 0)
        self.assertEqual(self.config.read_bytes(), before)
        self.config.chmod(0o666)
        self.assertNotEqual(self.check('check_saved_env "$@"', self.config, self.host, self.port, "database").returncode, 0)
        self.config.chmod(0o600)
        self.config.write_text(
            "CPG_HOST=" + self.host + "\nCPG_PORT=" + self.port + "\nCPG_USER=cpg\nCPG_DATABASE=postgres\n",
            encoding="utf-8",
        )
        self.assertNotEqual(self.check('check_saved_env "$@"', self.config, self.host, self.port, "database").returncode, 0)
        self.assertEqual(self.check('check_saved_env "$@"', self.config, self.host, self.port, "client").returncode, 0)

    def test_hba_and_managed_instance_must_match(self):
        self.assertEqual(self.state().returncode, 0)
        self.assertNotEqual(self.state(peer="10.0.0.0/24").returncode, 0)
        hba = self.dir / "hba"
        hba.write_text(f"hostnossl postgres cpg {self.peer} scram-sha-256\n", encoding="utf-8")
        self.assertNotEqual(self.state().returncode, 0)
        self.write_env()
        self.assertEqual(self.state().returncode, 0)
        self.assertNotEqual(self.state(peer="10.0.0.12/32").returncode, 0)
        hba.write_text(f"hostssl postgres cpg {self.peer} scram-sha-256\n", encoding="utf-8")
        self.assertNotEqual(self.state(mode="0").returncode, 0)
        (self.dir / "conf").write_text("listen_addresses = '10.0.0.22'\nport = 55432\n", encoding="utf-8")
        self.assertNotEqual(self.state().returncode, 0)

    @unittest.skipUnless(shutil.which("openssl"), "证书身份检查需要 OpenSSL")
    def test_tls_requires_valid_hostname_address_keys_and_exported_ca(self):
        self.write_env()
        tls = self.dir / "tls"
        tls.mkdir()
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=tls, capture_output=True, check=True)
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", "ca.key")
        openssl("req", "-x509", "-new", "-sha256", "-key", "ca.key", "-subj", "/CN=fixture-ca",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-out", "ca.crt", "-days", "1")
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", "server.key")
        openssl("req", "-new", "-sha256", "-key", "server.key", "-subj", "/CN=pg.test", "-out", "server.csr")
        (tls / "ext").write_text(
            f"basicConstraints=CA:FALSE\nsubjectAltName=DNS:pg.test,IP:{self.host}\nextendedKeyUsage=serverAuth\n",
            encoding="utf-8",
        )
        openssl("x509", "-req", "-sha256", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-set_serial", "2",
                "-extfile", "ext", "-out", "server.crt", "-days", "1")
        self.assertEqual(self.state().returncode, 0)
        self.assertNotEqual(self.state(name="wrong.test").returncode, 0)
        self.assertNotEqual(self.state(mode="0").returncode, 0)
        saved_host, self.host = self.host, "10.0.0.22"
        self.assertNotEqual(self.state().returncode, 0)
        self.host = saved_host
        published = self.dir / "published-ca"
        published.write_bytes((tls / "server.crt").read_bytes())
        self.assertNotEqual(self.state().returncode, 0)
        published.write_bytes((tls / "ca.crt").read_bytes())
        self.assertEqual(self.state().returncode, 0)
        hba = self.dir / "hba"
        hba.write_text(
            f"hostssl postgres cpg {self.peer} scram-sha-256\n"
            f"hostssl cpg_mtls cpg {self.peer} scram-sha-256 clientcert=verify-full\n"
            f"host cpg_mtls all {self.peer} reject\n",
            encoding="utf-8",
        )
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", "client.key")
        openssl("req", "-new", "-sha256", "-key", "client.key", "-subj", "/CN=cpg", "-out", "client.csr")
        (tls / "client-ext").write_text(
            "basicConstraints=CA:FALSE\nsubjectAltName=DNS:cpg\nextendedKeyUsage=clientAuth\n",
            encoding="utf-8",
        )
        openssl("x509", "-req", "-sha256", "-in", "client.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-set_serial", "3",
                "-extfile", "client-ext", "-out", "client.crt", "-days", "1")
        (self.dir / "client.crt").write_bytes((tls / "client.crt").read_bytes())
        (self.dir / "client.key").write_bytes((tls / "client.key").read_bytes())
        self.assertEqual(self.state().returncode, 0)
        (self.dir / "client.key").write_bytes((tls / "ca.key").read_bytes())
        self.assertNotEqual(self.state().returncode, 0)
        (self.dir / "client.key").unlink()
        (self.dir / "client.crt").unlink()
        (tls / "server.key").write_bytes((tls / "ca.key").read_bytes())
        self.assertNotEqual(self.state().returncode, 0)

    def test_cli_help_and_argument_validation_exit_with_code_2(self):
        scripts = (
            "capture-info.sh",
            "install-postgres.sh",
            "provision-client.sh",
            "provision-db.sh",
            "build.sh",
            "run-all.sh",
            "run-matrix.sh",
        )
        for name in scripts:
            script = str(HERE / name)
            with self.subTest(script=name):
                ok = subprocess.run(["bash", script, "--help"], capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(ok.returncode, 0, ok.stderr)
                bad_help = subprocess.run(["bash", script, "--help", "--unknown"],
                                          capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(bad_help.returncode, 2, bad_help.stderr)

        for cmd, extra_env in (
            (["capture-info.sh", "extra"], {}),
            (["install-postgres.sh"], {}),
            (["install-postgres.sh", "client", "extra"], {}),
            (["provision-client.sh"], {}),
            (["provision-client.sh", "10.0.0.10", "55432", "extra"], {}),
            (["provision-db.sh"], {}),
            (["provision-db.sh", "10.0.0.10", "55432", "extra"], {"DB_CPUS": "0-3", "CLIENT_CIDR": "10.0.0.11/32"}),
            (["provision-db.sh", "10.0.0.10"], {}),
            (["provision-db.sh", "10.0.0.10"], {"DB_CPUS": "0-3"}),
            (["build.sh", "extra"], {}),
            (["run-matrix.sh", "--unknown"], {}),
            (["run-matrix.sh", "--phase"], {}),
        ):
            with self.subTest(cmd=cmd, extra_env=extra_env):
                env = {k: v for k, v in os.environ.items() if k not in {"DB_CPUS", "CLIENT_CIDR"}} | extra_env
                res = subprocess.run(["bash", str(HERE / cmd[0]), *cmd[1:]], env=env,
                                     capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(res.returncode, 2, res.stderr)


class ProvisionTemplateTests(unittest.TestCase):
    def test_provision_db_enforces_symmetric_256bit_tls13_ciphers_and_pq_groups(self):
        script = (HERE / "provision-db.sh").read_text(encoding="utf-8")
        self.assertIn("ssl_min_protocol_version = 'TLSv1.3'", script)
        self.assertIn("ssl_groups = 'MLKEM1024:MLKEM768:X25519MLKEM768'", script)
        self.assertIn(
            "ssl_tls13_ciphers = 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256'",
            script,
        )


if __name__ == "__main__":
    unittest.main()
