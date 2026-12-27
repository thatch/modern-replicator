import io
import mmap
import threading

import modern_replicator
import pytest
from modern_replicator import CacheEntry, ProxyHandler

PATH = "/packages/test.whl"
URL = "https://files.pythonhosted.org" + PATH
DATA = b"0123456789"


class Connection:
    def __init__(self, request: bytes):
        self.rfile = io.BytesIO(request)
        self.wfile = io.BytesIO()

    def makefile(self, mode, bufsize):
        return self.rfile if "r" in mode else self.wfile

    def sendall(self, b):
        self.wfile.write(b)


@pytest.fixture(autouse=True)
def cached_file(tmp_path):
    modern_replicator.DIRS[:] = [str(tmp_path)]
    path = CacheEntry(URL).cache_path
    path.parent.mkdir(parents=True)
    path.write_bytes(DATA)


def get(range_header):
    request = f"GET {PATH} HTTP/1.0\r\nHost: files.pythonhosted.org\r\n"
    if range_header:
        request += f"Range: {range_header}\r\n"
    conn = Connection((request + "\r\n").encode())
    ProxyHandler(conn, ("127.0.0.1", 1234), None)
    head, body = conn.wfile.getvalue().split(b"\r\n\r\n", 1)
    status, *lines = head.decode("latin-1").split("\r\n")
    return int(status.split()[1]), dict(x.split(": ", 1) for x in lines), body


@pytest.mark.parametrize(
    "header,content_range,body",
    [
        ("bytes=2-4", "bytes 2-4/10", b"234"),
        ("bytes=7-", "bytes 7-9/10", b"789"),
        ("bytes=-3", "bytes 7-9/10", b"789"),
        ("bytes=-99", "bytes 0-9/10", DATA),
        ("bytes=8-99", "bytes 8-9/10", b"89"),
    ],
)
def test_206(header, content_range, body):
    status, headers, got = get(header)
    assert status == 206
    assert headers["Content-Range"] == content_range
    assert headers["Content-Length"] == str(len(body))
    assert got == body


@pytest.mark.parametrize(
    "header",
    ["bytes=10-", "bytes=5-2", "bytes=-0", "bytes=0-1,3-4", "items=0-1"],
)
def test_416(header):
    status, headers, body = get(header)
    assert status == 416
    assert headers["Content-Range"] == "bytes */10"
    assert headers["Content-Length"] == "0"
    assert body == b""


@pytest.mark.parametrize(
    "header", [None, "bytes", "bytes=", "bytes=-", "bytes=a-b", "bytes=1--2"]
)
def test_200(header):
    status, headers, body = get(header)
    assert status == 200
    assert "Content-Range" not in headers
    assert body == DATA


def test_range_ahead_of_download(tmp_path):
    """A range past the downloaded prefix waits for those bytes."""
    ce = CacheEntry(URL)
    ce.length = len(DATA)
    ce.fd = io.BytesIO()
    ce.mmap = mmap.mmap(-1, len(DATA))
    ce.sofar = 2
    ce.mmap_created.set()
    out = io.BytesIO()
    t = threading.Thread(target=ce.send_to_client, args=(out, 5, 8))
    t.start()
    t.join(0.1)
    assert t.is_alive()
    assert out.getvalue() == b""

    ce.mmap[:] = DATA
    ce.sofar = len(DATA)
    t.join(5)
    assert out.getvalue() == b"567"
