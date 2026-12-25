"""Keep slow downloads usable and failed entries retryable."""

import io
import threading
from unittest.mock import patch

import pytest
import modern_replicator as m


@pytest.fixture
def ce(tmp_path):
    with patch.object(m, "DIRS", [tmp_path]):
        yield m.CacheEntry("https://files.pythonhosted.org/state-test")


def test_empty_cached_file(ce):
    ce.cache_path.parent.mkdir(parents=True)
    ce.cache_path.touch()
    assert ce.check_already_cached()
    ce.send_to_client(io.BytesIO())


def test_failed_cached_mapping_does_not_publish_length(ce):
    ce.cache_path.parent.mkdir(parents=True)
    ce.cache_path.write_bytes(b"data")
    with patch.object(m.mmap, "mmap", side_effect=OSError("mapping failed")):
        with pytest.raises(OSError):
            ce.check_already_cached()
    assert ce.length is None
    assert ce.fd is None
    assert not ce.mmap_created.is_set()
    assert ce.check_already_cached()


def test_error_is_published_before_readers_wake(ce):
    wake = ce.mmap_created.set

    def check_error():
        assert ce.download_error.is_set()
        wake()
        ce.send_to_client(io.BytesIO())

    with patch.object(ce.mmap_created, "set", check_error):
        ce.fail_download()


def test_cleanup_precedes_cache_eviction(ce):
    m.ACTIVE_CACHE[ce.url] = ce

    def unlink(path):
        assert m.ACTIVE_CACHE.get(ce.url) is ce

    with patch.object(m.os, "unlink", unlink):
        ce.fail_download()
    assert ce.url not in m.ACTIVE_CACHE


def test_reader_waits_through_temporary_stall(ce):
    ce.length = 4
    release = threading.Event()
    waiting = threading.Event()

    class SlowResponse(io.BytesIO):
        def read(self, n=-1):
            raise AssertionError("must use read1")

        def read1(self, n=-1):
            waiting.set()
            assert release.wait(5)
            return super().read(n)

    worker = threading.Thread(target=ce.save_to_disk, args=(SlowResponse(b"data"), 4))
    output = io.BytesIO()
    reader = threading.Thread(target=ce.send_to_client, args=(output,))
    worker.start()
    reader.start()
    try:
        assert waiting.wait(2)
        reader.join(1.3)
        assert reader.is_alive(), (
            "reader must not abandon the upstream after one second"
        )
    finally:
        release.set()
        worker.join(5)
        reader.join(5)
    assert not worker.is_alive()
    assert not reader.is_alive()
    assert output.getvalue() == b"data"
    assert ce.file_complete.is_set()


def test_empty_download(ce):
    ce.length = 0
    ce.save_to_disk(io.BytesIO(), 0)
    assert ce.file_complete.is_set()
    ce.send_to_client(io.BytesIO())
    assert ce.cache_path.read_bytes() == b""
