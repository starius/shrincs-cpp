#!/usr/bin/env python3
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / ".sources/libOTe/cryptoTools/cryptoTools/Circuit/BetaCircuit.cpp"
SNIPPET = ROOT / "tools/patches/betacircuit_write_bristol.inc"
START_MARKER = "    struct GateNode\n"
END_MARKER = "    void BetaCircuit::readBristol(std::istream& in)\n"


def main() -> int:
    if not TARGET.is_file():
        raise SystemExit(f"missing target file: {TARGET}")
    if not SNIPPET.is_file():
        raise SystemExit(f"missing snippet file: {SNIPPET}")

    original = TARGET.read_text()
    replacement = SNIPPET.read_text().rstrip() + "\n\n"

    start = original.find(START_MARKER)
    if start == -1:
        raise SystemExit("unable to find GateNode marker in BetaCircuit.cpp")
    end = original.find(END_MARKER, start)
    if end == -1:
        raise SystemExit("unable to find readBristol marker in BetaCircuit.cpp")

    updated = original[:start] + replacement + original[end:]
    if updated != original:
        TARGET.write_text(updated)
    return 0


if __name__ == "__main__":
    sys.exit(main())
