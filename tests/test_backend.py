#!/usr/bin/env python3
"""配置生成及输入边界测试，不需要连接真实 VPN。"""
import os
import pathlib
import shlex
import stat
import subprocess
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMMON = ROOT / 'packages/l2tp-ipsec-client/files/usr/lib/l2tp-ipsec-client/common.sh'
RPCD = ROOT / 'packages/l2tp-ipsec-client/files/usr/libexec/rpcd/l2tp-ipsec-client'


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


class BackendTests(unittest.TestCase):
    def run_shell(self, script, directory=None):
        defaults = {
            'server': 'vpn.example.com', 'username': 'test-user',
            'password': 'test-password', 'psk': 'test-psk',
            'ike': 'aes256-sha256-modp2048', 'esp': 'aes256-sha1',
            'local_id': '', 'remote_id': '', 'mtu': '1400',
            'lcp_interval': '30', 'lcp_failure': '5',
            'retry_interval': '30', 'retry_max_attempts': '0', 'probe_ip': '10.20.0.10',
            'routes': '10.20.0.0/16 10.30.0.7/32',
            'routing_mode': 'rules', 'vpn_dns': '', 'domains': '', 'domain_prefixes': '', 'domain_suffixes': '',
            'server_ip': '192.0.2.20', 'local_ip': '192.0.2.10',
        }
        prefix = '\n'.join(f'{key}={shlex.quote(value)}' for key, value in defaults.items())
        if directory:
            prefix += '\nLP_DIR=' + shlex.quote(str(directory))
        return subprocess.run(['sh', '-c', f'. {shlex.quote(str(COMMON))}\n{prefix}\n{script}'],
                              capture_output=True, text=True)

    def test_valid_defaults_and_routes(self):
        result = self.run_shell('lp_validate || { printf "%s" "$LP_ERROR"; exit 1; }')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rejects_invalid_config(self):
        cases = {
            'server': ['https://vpn.example.com', 'x;touch /tmp/injected', '', 'bad\nhost', '10.20.0.1\n10.20.0.2'],
            'password': ['', 'pw\nrefuse-pap'],
            'psk': ['', 'pw\nconnections { evil {} }'],
            'ike': ['aes256-sha256-modp2048\nversion = 2', 'unknown'],
            'routes': ['0.0.0.0/0', '10.0.0.0/33', '999.1.2.3/16', '10.0.0.0;touch /tmp/x'],
            'mtu': ['0', '1461', '1;exit', '999999999999999999'],
            'probe_ip': ['https://example.com', '256.0.0.1', '-option', 'a;touch /tmp/x', 'host:80', 'bad\nhost', '10.20.0.1\n10.20.0.2'],
            'retry_interval': ['0', '3601', '1;exit'], 'retry_max_attempts': ['-1', '10001', 'foo'],
            'routing_mode': ['unknown'], 'vpn_dns': ['bad', '256.0.0.1'],
            'domains': ['https://example.com', '*.example.com', 'example.com/path', '.example.com'],
            'domain_prefixes': ['api..', '*.'], 'domain_suffixes': ['com.', 'foo..com'],
        }
        for key, values in cases.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    result = self.run_shell(f'{key}={shlex.quote(value)}\nlp_validate')
                    self.assertNotEqual(result.returncode, 0)

    def test_render_quotes_permissions_and_protocol(self):
        with tempfile.TemporaryDirectory() as temp:
            target = pathlib.Path(temp)
            password = 'pw "quoted" \\ slash $HOME `date` # ;'
            psk = 'PSK "quote" \\ $HOME $(date) # ;'
            script = f'password={shlex.quote(password)}\npsk={shlex.quote(psk)}\nlp_validate && lp_render'
            result = self.run_shell(script, target)
            self.assertEqual(result.returncode, 0, result.stderr)
            ppp = (target / 'ppp.options').read_text()
            swan = (target / 'swanctl.conf').read_text()
            escaped = lambda text: text.replace('\\', '\\\\').replace('"', '\\"')
            self.assertIn(f'password "{escaped(password)}"', ppp)
            self.assertIn(f'secret = "{escaped(psk)}"', swan)
            self.assertIn('mode = transport', swan)
            self.assertIn('version = 1', swan)
            self.assertIn('remote_ts = 192.0.2.20/32[udp/1701]', swan)
            self.assertIn('nodefaultroute', ppp)
            # 3 秒重发一次，30 次约 90 秒，给手机确认留出时间
            self.assertIn('pap-max-authreq 30', ppp)
            self.assertIn('usepeerdns', ppp)
            for option in ['refuse-eap', 'refuse-chap', 'refuse-mschap', 'refuse-mschap-v2']:
                self.assertIn(option, ppp)
            self.assertNotIn('refuse-pap', ppp)
            for name in ['ppp.options', 'swanctl.conf', 'strongswan.conf']:
                self.assertEqual(stat.S_IMODE((target / name).stat().st_mode), 0o600)
            self.assertEqual((target / 'routes').read_text().splitlines(), ['10.20.0.0/16', '10.30.0.7/32'])

    def test_empty_routes_generate_no_default_route(self):
        with tempfile.TemporaryDirectory() as temp:
            target = pathlib.Path(temp)
            result = self.run_shell('routes=""\nlp_validate && lp_render', target)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((target / 'routes').read_text().strip(), '')

    def test_modes_render_combined_rules(self):
        with tempfile.TemporaryDirectory() as temp:
            target = pathlib.Path(temp)
            result = self.run_shell("domains='api.example.com'\ndomain_prefixes='api. internal-'\ndomain_suffixes='example.org'\nlp_validate && lp_render", target)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((target / 'routing-mode').read_text().strip(), 'rules')
            self.assertEqual((target / 'domain-rules').read_text().splitlines(), [
                'exact api.example.com', 'prefix api.', 'prefix internal-', 'suffix example.org'])
            result = self.run_shell("routing_mode=full\ndomains='api.example.com'\nlp_validate && lp_render", target)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((target / 'routing-mode').read_text().strip(), 'full')
            self.assertEqual((target / 'domain-rules').read_text(), '')

    def test_probe_supports_ip_and_domain(self):
        for value in ['10.20.0.10', 'intranet.example.com', 'localhost', 'internal-app.example.org']:
            with self.subTest(value=value):
                self.assertEqual(self.run_shell(f'probe_ip={shlex.quote(value)}\nlp_validate').returncode, 0)

    def test_domain_rule_limit(self):
        value = ' '.join('example.com' for _ in range(513))
        self.assertNotEqual(self.run_shell(f'domains={shlex.quote(value)}\nlp_validate').returncode, 0)

    def test_ipsec_query_timeout_stops_swanctl_itself(self):
        with tempfile.TemporaryDirectory() as temp:
            target = pathlib.Path(temp)
            bindir = target / 'bin'
            bindir.mkdir()
            # 模拟 charon 卡住、swanctl 一直等回复；exec 后 PID 不变，记下的就是实际在跑的进程
            swanctl = bindir / 'swanctl'
            swanctl.write_text(f'#!/bin/sh\necho "$$" > {shlex.quote(str(target / "pid"))}\nexec sleep 30\n')
            swanctl.chmod(0o755)
            started = time.monotonic()
            result = self.run_shell(f'PATH={shlex.quote(str(bindir))}:$PATH\n'
                                    'lp_has_ipsec; echo "rc=$? command_pid=$command_pid"', target)
            # 2 表示查不出来，和「查到没有 SA」的 1 区分开
            self.assertIn('rc=2 command_pid=\n', result.stdout)
            self.assertLess(time.monotonic() - started, 9)
            pid = int((target / 'pid').read_text())
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and alive(pid):
                time.sleep(0.05)
            self.assertFalse(alive(pid), '超时后 swanctl 仍在运行')
            self.assertEqual(list(target.glob('sas.*')), [])
            # 正常返回时照常读到输出
            swanctl.write_text('#!/bin/sh\necho "l2tpipsec: #1, ESTABLISHED"\necho "l2tpipsec: #2, reqid 1, INSTALLED"\n')
            ok = self.run_shell(f'PATH={shlex.quote(str(bindir))}:$PATH\nlp_has_ipsec; echo "rc=$?"', target)
            self.assertIn('rc=0', ok.stdout)
            # 查询成功但没有 SA 才是断线；swanctl 自己报错（例如内存不足）仍是无法判断
            for code, expected in ((0, 1), (12, 2)):
                swanctl.write_text(f'#!/bin/sh\nexit {code}\n')
                result = self.run_shell(f'PATH={shlex.quote(str(bindir))}:$PATH\nlp_has_ipsec; echo "rc=$?"', target)
                self.assertIn(f'rc={expected}', result.stdout)

    def rpc_status(self, target, phase, swanctl):
        """跑真实的状态接口，只替换系统路径和 JSON 库，返回最后写入的各字段。"""
        bindir, net = target / 'bin', target / 'net'
        bindir.mkdir(exist_ok=True)
        net.mkdir(exist_ok=True)
        for name, source in (('swanctl', swanctl), ('ip', ':')):
            path = bindir / name
            path.write_text(f'#!/bin/sh\n{source}\n')
            path.chmod(0o755)
        (target / 'worker.pid').write_text(f'{os.getpid()}\n')
        (target / 'ppp.up').touch()
        (target / 'status.json').write_text(phase)
        jshn = target / 'jshn.sh'
        jshn.write_text('json_load() { status_phase=$1; }\njson_get_var() { phase=$status_phase; }\njson_dump() { :; }\n'
                        'json_add_string() { echo "$1=$2"; }\njson_add_boolean() { echo "$1=$2"; }\n')
        script = RPCD.read_text()
        for old, new in (('/usr/lib/l2tp-ipsec-client/common.sh', COMMON), ('/usr/share/libubox/jshn.sh', jshn),
                         ('/sys/class/net/l2tp-vpn', net), ('\tlp_load\n', '\tprobe_ip=; routing_mode=rules\n')):
            self.assertIn(old, script)
            script = script.replace(old, str(new))
        result = subprocess.run(['sh', '-c', script, 'rpcd', 'call', 'status'], capture_output=True, text=True,
                                env={**os.environ, 'LP_DIR': str(target), 'PATH': f'{bindir}:{os.environ["PATH"]}'})
        self.assertEqual(result.returncode, 0, result.stderr)
        return dict(line.split('=', 1) for line in result.stdout.splitlines())

    def test_status_follows_worker_when_ipsec_query_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            target = pathlib.Path(temp)
            # 查不出来：worker 仍保持连接，页面也不能报断线，否则用户会手动重连
            unknown = self.rpc_status(target, 'connected', 'exit 12')
            self.assertEqual(unknown['ipsec'], '1')
            self.assertNotIn('phase', unknown)
            # 查询成功但没有 SA：照旧报断线
            gone = self.rpc_status(target, 'connected', 'exit 0')
            self.assertEqual((gone['ipsec'], gone['phase']), ('0', 'error'))
            # 还没连上时查不出来，不能显示成已建立
            self.assertEqual(self.rpc_status(target, 'ipsec', 'exit 12')['ipsec'], '0')
            up = 'echo "l2tpipsec: #1, ESTABLISHED"; echo "l2tpipsec: #1, reqid 1, INSTALLED"'
            self.assertEqual(self.rpc_status(target, 'ppp', up)['ipsec'], '1')

    def test_syntax_and_json(self):
        import json
        for path in (ROOT / 'packages').rglob('*'):
            if not path.is_file():
                continue
            if path.read_text().startswith('#!/bin/sh'):
                result = subprocess.run(['sh', '-n', str(path)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, str(path) + result.stderr)
            elif path.suffix == '.json':
                json.loads(path.read_text())


if __name__ == '__main__':
    unittest.main(verbosity=2)
