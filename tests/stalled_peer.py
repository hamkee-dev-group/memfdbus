import contextlib
import fcntl
import os
import socket
import struct
import subprocess
import sys
import termios
import time

MAGIC = 0x4d464442
VERSION = 1
CMD_GET = 2
CMD_LIST = 3
HEADER = struct.Struct("=IHHIIQQIIII")
BOUND = 3

bin_path, tmp, fixture_bin = sys.argv[1:]


def connect(sock_path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(BOUND)
    sock.connect(sock_path)
    return sock


@contextlib.contextmanager
def running_broker(name, executable=bin_path):
    sock_path = os.path.join(tmp, name + ".sock")
    with open(os.path.join(tmp, name + ".log"), "wb") as log:
        broker = subprocess.Popen([executable, "broker", "--socket", sock_path],
                                  stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            try:
                connect(sock_path).close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise AssertionError(f"{name}: broker did not accept connections")
        yield broker, sock_path
    finally:
        broker.kill()
        broker.wait()


def header(cmd, name_len=0):
    return HEADER.pack(MAGIC, VERSION, cmd, 0, 0, 0, 0, name_len, 0, 0, 0)


def expect_served(sock_path):
    return subprocess.run([bin_path, "list", "--socket", sock_path],
                          stdout=subprocess.PIPE, timeout=BOUND, check=True).stdout


def drain(sock):
    with sock.makefile("rb") as stream:
        return stream.read()


def expect_shutdown(broker, sock_path):
    broker.terminate()
    status = broker.wait(timeout=BOUND)
    if status != 0 or os.path.lexists(sock_path):
        raise AssertionError(f"SIGTERM: status {status}, socket exists: {os.path.lexists(sock_path)}")


def start_list(sock):
    sock.sendall(header(CMD_LIST))
    response = bytearray()
    while len(response) < HEADER.size:
        data = sock.recv(HEADER.size - len(response))
        if not data:
            raise AssertionError("broker closed before sending LIST header")
        response.extend(data)
    fields = HEADER.unpack(response)
    if fields[:4] != (MAGIC, VERSION, CMD_LIST, 0):
        raise AssertionError(f"unexpected LIST header {fields}")
    return fields[8]


with running_broker("stall-read") as (broker, sock_path):
    for request in (b"\x01", header(CMD_GET, name_len=64)):
        with connect(sock_path) as stalled:
            deadline = time.monotonic() + BOUND
            stalled.sendall(request)
            expect_served(sock_path)
            drain(stalled)
            if time.monotonic() > deadline:
                raise AssertionError(f"broker took over {BOUND} s to release incomplete request")

    with connect(sock_path) as stalled:
        stalled.sendall(b"\x01")
        # On a Unix stream TIOCOUTQ reaches zero when the broker consumes the byte.
        deadline = time.monotonic() + BOUND
        while struct.unpack("i", fcntl.ioctl(stalled, termios.TIOCOUTQ, bytes(4)))[0]:
            if time.monotonic() >= deadline:
                raise AssertionError("broker did not read partial header")
            time.sleep(0.001)
        expect_shutdown(broker, sock_path)

with running_broker("stall-response", fixture_bin) as (broker, sock_path):
    # Fits in the initial object store, but the LIST text must grow past the send buffer.
    for i in range(32):
        subprocess.run([bin_path, "put", "-", "--name", f"{i}-" + "n" * 240,
                        "--socket", sock_path], input=b"", stdout=subprocess.DEVNULL,
                       timeout=BOUND, check=True)

    with connect(sock_path) as reader:
        advertised = start_list(reader)
        listing = drain(reader)
        if len(listing) != advertised or advertised <= 8192:
            raise AssertionError(f"prepared LIST: received {len(listing)} of {advertised} bytes")

    with connect(sock_path) as stalled:
        advertised = start_list(stalled)
        if advertised != len(listing) or expect_served(sock_path) != listing:
            raise AssertionError("concurrent LIST requests did not match the prepared listing")
        partial = drain(stalled)
        if not (0 < len(partial) < advertised and listing.startswith(partial)):
            raise AssertionError(f"expected truncated LIST, received {len(partial)} of {advertised} bytes")

    with connect(sock_path) as stalled:
        start_list(stalled)
        if not stalled.recv(1, socket.MSG_PEEK):
            raise AssertionError("broker closed before writing LIST body")
        expect_shutdown(broker, sock_path)
