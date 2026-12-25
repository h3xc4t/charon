"""Reserved address space."""

from pathlib import Path

import pytest

import charon
from charon import errors

LIMIT = 20
GRANULE = 65536


def test_granules(tmp_path: Path) -> None:
    with charon.Engine(
        quirks=[
            "lazy_commit",
            "decommit_may_lose_granules",
            "map_may_lose_granules",
            "open_may_modify_at_fd_limit",
        ]
    ) as engine:
        with pytest.raises(errors.InvalidInputError):
            _ = engine.reserve(3, 1)
        memory = engine.reserve(GRANULE, 2)
        with pytest.raises(errors.InvalidInputError):
            _ = memory.write(0, b"nothing there")
        memory.commit(0, 2).result(LIMIT)
        assert memory.write(0, b"memory").result(LIMIT) == 6
        assert memory.read(0, 8).result(LIMIT) == b"memory\0\0"
        memory.advise(0, "will need").result(LIMIT)

        file = engine.open(tmp_path / "file", "read", "write", "create")
        assert memory.write_file(0, 6, file, 0).result(LIMIT) == 6
        assert memory.read_file(1, file, 0).result(LIMIT) == 6
        assert memory.read(1, 6).result(LIMIT) == b"memory"

        file.truncate(GRANULE).result(LIMIT)
        mapped = engine.reserve(GRANULE, 1, files=True)
        mapped.map(file, 0, 0).result(LIMIT)
        with pytest.raises(errors.InvalidInputError):
            _ = mapped.read(0, 6)
        assert mapped.write_file(0, 6, file, GRANULE).result(LIMIT) == 6
        mapped.unmap(0).result(LIMIT)
        assert file.read(9, offset=GRANULE).result(LIMIT) == b"memory"
        file.close()

        memory.decommit(0, 2).result(LIMIT)
        with pytest.raises(errors.InvalidInputError):
            _ = memory.read(0, 1)
