#!/usr/bin/env python3
"""Actual release binary fixture; no user D-Bus, vault, or systemd service."""
import errno
import json
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
import time


def private_dir(path):
    assert path.is_absolute() and not path.is_symlink()
    s = path.stat()
    assert stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700


def make_private(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as f:
        f.write(data)


def read_json(client, request):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(3)
        stream.connect(str(client))
        stream.sendall(request)
        reply = bytearray()
        while chunk := stream.recv(4096):
            reply.extend(chunk)
            assert len(reply) <= 16384
        return json.loads(reply)


def resources(pid):
    # Read only this synthetic child. No user process or GPU/temperature access.
    status = Path(f"/proc/{pid}/status").read_text().splitlines()
    rss = next(int(row.split()[1]) for row in status if row.startswith("VmRSS:"))
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    return int(fields[11]) + int(fields[12]), rss


def wait(pid, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got, status = os.waitpid(pid, os.WNOHANG)
        if got:
            return os.waitstatus_to_exitcode(status)
        time.sleep(0.05)
    raise TimeoutError("synthetic service did not exit")


def run(binary, fixture):
    assert os.getuid() != 0 and os.getuid() == os.geteuid()
    assert fixture.name.startswith("mypass-check.")
    private_dir(fixture)
    runtime, data = fixture / "runtime", fixture / "data"
    private_dir(runtime)
    private_dir(data)
    assert Path(os.environ["XDG_RUNTIME_DIR"]) == runtime and Path(os.environ["XDG_DATA_HOME"]) == data
    assert not (data / "mypass").exists() and not (runtime / "mypass").exists()
    env = {k: v for k, v in os.environ.items() if not k.startswith("LISTEN_")}
    def cli(args, *, overrides=None, omit=(), success=True):
        child_env = env | (overrides or {})
        for key in omit:
            child_env.pop(key, None)
        result = subprocess.run([binary, "registry", *args], env=child_env, capture_output=True, timeout=3)
        if success:
            assert result.returncode == 0, result.stderr
            return json.loads(result.stdout)
        assert result.returncode == 1 and result.stdout == b"", "unsafe socket fallback"
    def wire(command, base=data):
        return b"BASE " + os.fsencode(base).hex().encode() + b" " + command + b"\n"
    first = subprocess.run([binary, "registry", "list"], env=env, check=True, capture_output=True, timeout=3)
    assert json.loads(first.stdout) == {"vaults": [], "selected": None, "remembered_unavailable": False}
    assert not (data / "mypass").exists()
    # An absent/empty/invalid runtime setting is not evidence that the
    # service endpoint is absent, even when the data root is empty.
    cli(["list"], omit=("XDG_RUNTIME_DIR",), success=False)
    cli(["list"], overrides={"XDG_RUNTIME_DIR": ""}, success=False)
    cli(["list"], overrides={"XDG_RUNTIME_DIR": str(fixture / "missing-runtime")}, success=False)
    assert not (data / "mypass").exists()
    vault_root = data / "mypass"
    vault_root.mkdir(mode=0o700)
    for slot, ticket in (("personal", 7), ("work", 9)):
        directory = vault_root / slot
        directory.mkdir(mode=0o700)
        make_private(directory / "vault.mypass", bytes(65))
        make_private(directory / "origin", bytes([1]) + bytes([ticket]) * 16 + bytes(16))
    (vault_root / "vault-11111111111111111111111111111111").mkdir(mode=0o700)
    (runtime / "mypass").mkdir(mode=0o700)
    address = runtime / "mypass" / "registry.sock"
    assert len(os.fsencode(address)) < 108, "test runtime path too long"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(address))
        address.chmod(0o600)
        listener.listen(8)
        # systemd's documented sd_listen_fds contract, a synthetic child only.
        # The shell is immediately replaced by the release executable, retaining
        # its PID, and the only passed FD is the listening socket at fd 3.
        actions = [(os.POSIX_SPAWN_DUP2, listener.fileno(), 3)]
        def spawn(name):
            return os.posix_spawn("/bin/sh", ["sh", "-c", 'LISTEN_PID=$$ LISTEN_FDS=1 LISTEN_FDNAMES="$2" exec "$1" registry serve', "mypass-fixture", binary, name], env, file_actions=actions)
        wrong = spawn("incorrect")
        try:
            wrong_status = wait(wrong, 3)
        except TimeoutError:
            os.kill(wrong, signal.SIGKILL)
            os.waitpid(wrong, 0)
            raise
        assert wrong_status == 1
        pid = spawn("registry")
        reaped = False
        try:
            response = cli(["list"])
            assert response == {"vaults": [{"slot": "personal", "origin": "07" * 16}, {"slot": "work", "origin": "09" * 16}], "selected": "personal", "remembered_unavailable": False}
            assert not (vault_root / "selection-v1.json").exists()
            selected = cli(["select", "work", "09" * 16])
            assert selected["selected"] == "work" and not selected["remembered_unavailable"]
            assert read_json(address, wire(b"UNLOCK anything")) == {"error": "unavailable"}
            # The same-user socket must never operate against a different
            # custom XDG_DATA_HOME, or silently fall back if already present.
            other = fixture / "different-data"
            other.mkdir(mode=0o700)
            cli(["list"], overrides={"XDG_DATA_HOME": str(other)}, success=False)
            assert not (other / "mypass").exists()
            assert read_json(address, wire(b"SELECT work " + b"09" * 16, other)) == {"error": "unavailable"}
            assert cli(["list"])["selected"] == "work"
            cli(["list"], omit=("XDG_RUNTIME_DIR",), success=False)
            cli(["list"], overrides={"XDG_RUNTIME_DIR": ""}, success=False)
            address.chmod(0o644)
            cli(["list"], success=False)
            address.chmod(0o600)
            started = time.monotonic()
            before, rss = resources(pid)
            time.sleep(1)
            after, rss2 = resources(pid)
            assert after - before <= 1, "unexpected idle CPU usage"
            assert max(rss, rss2) < 32 * 1024, "unexpected idle RSS"
            result = wait(pid, 20)
            reaped = True
            elapsed = time.monotonic() - started
            assert result == 0 and 14.5 <= elapsed <= 21, (result, elapsed)
            # Queue the actual first client before reactivating the service.
            # The manager still owns the listener across a normal idle exit.
            selection = vault_root / "selection-v1.json"
            saved = selection.stat()
            with ThreadPoolExecutor(max_workers=1) as worker:
                pending = worker.submit(cli, ["list"])
                assert select.select([listener], [], [], 1)[0] == [listener]
                pid = spawn("registry")
                reaped = False
                assert pending.result(timeout=3) == selected
            assert cli(["list"]) == selected
            assert wait(pid, 20) == 0
            reaped = True
            # Listener held but service not activated must time out.
            cli(["list"], success=False)
            print(f"Registry synthetic activation: selection persists, idle={elapsed:.2f}s CPU ticks={after-before}, RSS={max(rss, rss2)}KiB, exited; real vault untouched")
        finally:
            if not reaped:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
    # Reproduce a manager losing its listening fd while the mode-0600
    # pathname remains. Never fall back to an uncoordinated local snapshot.
    with socket.socket(socket.AF_UNIX) as probe:
        assert probe.connect_ex(str(address)) == errno.ECONNREFUSED
    cli(["list"], success=False)
    address.unlink()

    # Real systemd activation on a newly bound socket after runtime turnover.
    # No running user manager, user bus, or installed unit is involved.
    fresh = fixture / "session"
    fresh.mkdir(mode=0o700)
    (fresh / "mypass").mkdir(mode=0o700)
    for session in (runtime, fresh):
        endpoint = session / "mypass" / "registry.sock"
        overrides = {"XDG_RUNTIME_DIR": str(session)}
        command = ["systemd-socket-activate", "--fdname=registry", "--listen=" + str(endpoint),
                   "-E", "XDG_RUNTIME_DIR", "-E", "XDG_DATA_HOME"]
        if "LD_LIBRARY_PATH" in env:
            command.extend(["-E", "LD_LIBRARY_PATH"])
        with subprocess.Popen(command + [binary, "registry", "serve"], env=env | overrides,
                              umask=0o177, stderr=subprocess.DEVNULL) as manager:
            try:
                until = time.monotonic() + 3
                while not endpoint.is_socket():
                    assert manager.poll() is None and time.monotonic() < until, "activation failed"
                    time.sleep(0.01)
                endpoint.chmod(0o600)
                assert cli(["list"], overrides=overrides) == selected
                assert manager.wait(timeout=20) == 0
            finally:
                if manager.poll() is None:
                    manager.kill()
        endpoint.unlink()
    after_restart = selection.stat()
    assert (saved.st_ino, saved.st_mtime_ns) == (after_restart.st_ino, after_restart.st_mtime_ns)
    print("PASS queued reactivation, refused stale socket, same-path restart and fresh systemd activation, unchanged selection")
    # Socket absent: the one-shot path returns the exact saved selection.
    assert cli(["list"])["selected"] == "work"
    # Insecure pathname: no connection and no fallback. No real target here.
    address.symlink_to(fixture / "missing-synthetic-socket")
    cli(["list"], success=False)
    address.unlink()
    # Same-user endpoint with a structurally invalid reply: cannot be mistaken
    # for an authorized current selection, and local fallback remains forbidden.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as fake:
        fake.bind(str(address))
        address.chmod(0o600)
        fake.listen(1)
        def invalid_reply():
            fake.settimeout(3)
            with fake.accept()[0] as client:
                client.settimeout(3)
                request = bytearray()
                while not request.endswith(b"\n"):
                    chunk = client.recv(1024)
                    assert chunk and len(request) < 8192
                    request.extend(chunk)
                client.sendall(b'{"vaults":[],"selected":"personal","remembered_unavailable":false}\n')
        with ThreadPoolExecutor(max_workers=1) as worker:
            future = worker.submit(invalid_reply)
            cli(["list"], success=False)
            future.result(timeout=4)
    address.unlink()


if __name__ == "__main__":
    assert len(sys.argv) == 3
    run(os.path.abspath(sys.argv[1]), Path(sys.argv[2]))
