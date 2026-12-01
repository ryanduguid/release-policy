# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Fuzz pure policy selectors without reading files or calling GitHub."""

from __future__ import annotations

import sys

from scripts.required_checks import parse_required_checks


def test_one_input(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")

    try:
        checks = parse_required_checks(text)
    except ValueError:
        pass
    else:
        assert checks
        assert len(set(checks)) == len(checks)
        assert parse_required_checks("\n".join(check.label for check in checks)) == checks
        duplicate = f"{checks[0].label}\n{checks[0].label}"
        try:
            parse_required_checks(duplicate)
        except ValueError:
            pass
        else:
            raise AssertionError("duplicate required checks were accepted")


if __name__ == "__main__":
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
