"""Run as root in a private network namespace with the loopback interface up."""
import argparse
import errno
import ipaddress
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time


def wait_file(path):
    for _ in range(500):
        if path.exists():
            return path.read_text()
        time.sleep(0.02)
    raise TimeoutError(path)


def listener(address):
    sock = socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET)
    sock.bind((address, 0))
    sock.listen()
    return sock


def workload(root, outside, outside_address, address_a, address_b, restored_a, restored_b):
    try:
        server = listener(address_a)
        client = socket.socket(server.family)
        client.bind((address_b, 0))
        client.connect(server.getsockname())
        peer, _ = server.accept()
        server.close()
        external = socket.socket(server.family)
        external.bind((address_b, 0))
        external.connect((outside_address, outside))
        alias = external.dup()
        client.sendall(b'queued')
        (root / 'ready').write_text(str(peer.getsockname()[1]))
        wait_file(root / 'resume')
        assert peer.getsockname()[0] == restored_a
        assert client.getsockname()[0] == restored_b
        assert peer.getpeername()[0] == restored_b
        assert peer.recv(6, socket.MSG_WAITALL) == b'queued'
        peer.sendall(b'reply')
        assert client.recv(5, socket.MSG_WAITALL) == b'reply'
        for sock in (external, alias):
            try:
                sock.getpeername()
            except OSError as exc:
                assert exc.errno == errno.ENOTCONN
            else:
                raise AssertionError('external connection still established')
        (root / 'result').write_text('ok')
    except Exception as exc:
        (root / 'result').write_text(repr(exc))
        raise


def canonical(addr):
    address = ipaddress.ip_address(addr)
    return str(getattr(address, 'ipv4_mapped', None) or address)


def rpc_restore(criu, plugins, root, preserve, rule, maps):
    sys.path.insert(0, str(Path(criu).resolve().parents[1] / 'lib'))
    from pycriu import rpc_pb2 as rpc

    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with client, server, subprocess.Popen([criu, 'swrk', str(server.fileno())],
                                          pass_fds=[server.fileno()], env=dict(os.environ, CRIU_LIBS_DIR=plugins)) as proc:
        server.close()
        request = rpc.criu_req(type=rpc.RESTORE)
        opts = request.opts
        opts.images_dir_fd = -1
        opts.images_dir = str(root)
        opts.shell_job = True
        opts.tcp_close = preserve
        opts.tcp_established = not preserve
        rules = opts.tcp_preserve_between if preserve else opts.tcp_close_between
        rules.append(rule)
        opts.plugin_options.extend(maps)
        client.settimeout(15)
        client.sendall(request.SerializeToString())
        response = rpc.criu_resp.FromString(client.recv(65536))
        assert response.success, (root / 'restore.log').read_text()[-2000:]
        assert proc.wait(timeout=5) == 0
        return response.restore.pid


def exercise(criu, plugins, preserve, addresses, lock):
    a, b, new_a, new_b = addresses
    outside_addr = a
    if lock == 'iptables':
        if a.startswith('::ffff:'):
            outside_addr = '::ffff:127.0.0.1'
        else:
            outside_addr = '::1' if ':' in a else '127.0.0.1'
    with tempfile.TemporaryDirectory() as tmp, listener(outside_addr) as outside:
        root = Path(tmp)
        with open(os.devnull, 'r+b') as null:
            task = subprocess.Popen([sys.executable, __file__, 'worker', tmp,
                                     str(outside.getsockname()[1]), outside_addr, *addresses],
                                    stdin=null, stdout=null, stderr=null, start_new_session=True)
        restored = None
        try:
            outside.settimeout(10)
            conn, _ = outside.accept()
            port = wait_file(root / 'ready')
            common = ['-D', tmp, '--shell-job', '--no-default-config', '-v4']
            def run(*args):
                proc = subprocess.run([criu, *args, *common, '-o', 'test.log'])
                if proc.returncode:
                    log = root / 'test.log'
                    detail = log.read_text()[-3000:] if log.exists() else 'no log created'
                    raise RuntimeError(f'{args[0]} exited {proc.returncode}: {detail}')
            fw = 'ip6tables' if ':' in canonical(a) else 'iptables'
            before = subprocess.check_output([fw, '-S'])
            run('dump', '-t', str(task.pid), '--tcp-established', '--network-lock', lock)
            task.wait(timeout=5)
            policy_port = port if preserve else outside.getsockname()[1]
            endpoint = f'[{a}]' if ':' in a else a
            rule = f'{b},{endpoint}:{policy_port}' if lock == 'skip' else f'{a if preserve else outside_addr},{b}'
            flags = ['--tcp-close', '--tcp-preserve-between'] if preserve else [
                '--tcp-established', '--tcp-close-between']
            if preserve and lock == 'skip':
                invalid = [criu, 'restore', *common, '--libdir', plugins,
                           '--plugin-option', f'inet-remap.map={a},{b}',
                           '--plugin-option', f'inet-remap.map={a},{a}', '--tcp-established']
                failed = subprocess.run(invalid, capture_output=True)
                assert failed.returncode and b'conflicting destinations' in failed.stderr, failed.stderr
            maps = [f'inet-remap.map={canonical(a)},{canonical(new_a)}',
                    f'inet-remap.map={canonical(b)},{canonical(new_b)}']
            if a.startswith('::ffff:'):
                restored = rpc_restore(criu, plugins, root, preserve, rule, maps)
            else:
                run('restore', '-d', '--pidfile', str(root / 'pid'), '--libdir', plugins,
                    '--plugin-option', maps[0], '--plugin-option', maps[1], *flags, rule)
                restored = int((root / 'pid').read_text())
            (root / 'resume').touch()
            result = wait_file(root / 'result')
            assert result == 'ok', result
            conn.close()
            assert subprocess.check_output([fw, '-S']) == before, 'source firewall rules left behind'
        finally:
            if task.poll() is None:
                task.kill()
                task.wait()
            if restored and not (root / 'result').exists():
                try:
                    os.kill(restored, signal.SIGKILL)
                except ProcessLookupError:
                    pass


if __name__ == '__main__':
    if sys.argv[1:2] == ['worker']:
        workload(Path(sys.argv[2]), int(sys.argv[3]), *sys.argv[4:])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('criu')
        parser.add_argument('plugins')
        args = parser.parse_args()
        for ips in [('127.0.0.2', '127.0.0.3', '127.0.0.3', '127.0.0.2'),
                    ('fd00::2', 'fd00::3', 'fd00::3', 'fd00::2'),
                    ('::ffff:127.0.0.2', '::ffff:127.0.0.3', '::ffff:127.0.0.3', '::ffff:127.0.0.2')]:
            for keep in (True, False):
                for lock in ('skip', 'iptables'):
                    exercise(args.criu, args.plugins, keep, ips, lock)
                    print(f'PASS {ips[0]} preserve exception={keep} lock={lock}', flush=True)
