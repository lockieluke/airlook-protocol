# AGENTS.md — AIR-Look Protocol

Coding agent instructions for the `airlook-protocol` repository.

---

## Project Overview

Python client for the AIR-Look WiFi Ear Camera (Enjoy-866 / MoLink TX816 SoC).
Reverse-engineered UDP/TCP protocol for live MJPEG streaming and battery telemetry.

- **Language**: Python 3.11+
- **Package manager / runner**: [uv](https://docs.astral.sh/uv/)
- **Entry point**: `src/client.py`
- **Key deps**: `opencv-python`, `numpy`

---

## Build & Run Commands

```bash
# Install dependencies (uv manages the virtualenv automatically)
uv sync

# Run the live stream client
uv run src/client.py

# Run with explicit device IP
uv run src/client.py --ip 192.168.0.10

# Run headless (no OpenCV window)
uv run src/client.py --no-display

# Install the package entry point, then run via script name
uv pip install -e .
airlook --ip 192.168.0.10
```

---

## Testing

There is no test suite yet. When adding tests:

- Use **pytest** (add `pytest` as a dev dependency: `uv add --dev pytest`)
- Place tests under a top-level `tests/` directory
- Name files `test_*.py` and functions `test_*`

```bash
# Run all tests
uv run pytest

# Run a single test file
uv run pytest tests/test_protocol.py

# Run a single test function
uv run pytest tests/test_protocol.py::test_frame_assembly

# Run with verbose output
uv run pytest -v

# Run with stdout captured (useful for socket/threading tests)
uv run pytest -s
```

---

## Linting & Formatting

No linter or formatter is configured yet. Recommended additions:

```bash
# Add dev tools
uv add --dev ruff mypy

# Lint
uv run ruff check src/

# Format
uv run ruff format src/

# Type check
uv run mypy src/
```

Suggested `pyproject.toml` additions when configured:
```toml
[tool.ruff]
line-length = 88
target-version = "py311"

[tool.ruff.lint]
select = ["E", "F", "I", "UP"]

[tool.mypy]
python_version = "3.11"
strict = true
```

---

## Code Style Guidelines

### General

- Follow **PEP 8** conventions throughout.
- Line length: **88 characters** (black/ruff default).
- Use **4 spaces** for indentation — never tabs.
- Prefer clarity over brevity; the protocol is already complex.

### Imports

Imports are ordered in three groups separated by a blank line:

1. Standard library
2. Third-party packages
3. Local modules

```python
# Standard library
import socket
import struct
import threading
import queue

# Third-party
import cv2
import numpy as np

# Local
from src.protocol import parse_header
```

Never use wildcard imports (`from module import *`).

### Type Annotations

- Use `from typing import Optional` for Python 3.11 compatibility.
- All public method signatures must have type annotations.
- Use `Optional[T]` for values that may be `None`; avoid bare `None | T` union
  syntax unless the codebase is updated to Python 3.10+ style.

```python
from typing import Optional

def discover(self, timeout: float = 2.0) -> Optional[dict]:
    ...

battery_pct: Optional[int] = None
```

### Naming Conventions

| Kind | Convention | Example |
|---|---|---|
| Classes | `PascalCase` | `AirLookClient` |
| Methods / functions | `snake_case` | `keepalive_loop` |
| Variables | `snake_case` | `frame_data`, `cmd_id` |
| Constants | `UPPER_SNAKE_CASE` | `DISCOVERY_PORT`, `PKT_SOI` |
| Private helpers | leading underscore | `_draw_battery` |

### Constants & Magic Bytes

Define all protocol magic bytes and port numbers as **module-level constants**,
never inline them. Group related constants together with a blank line between
logical groups.

```python
DISCOVERY_PORT = 50000
VIDEO_PORT = 8032
CONTROL_PORT = 7060

DISCOVERY_MAGIC = b"\x99\x99"
PKT_SOI = 0x01
PKT_CONT = 0x03
PKT_EOI = 0x02
```

### Error Handling

- Always catch the **most specific** exception first; fall back to broad
  `Exception` only where a thread must stay alive.
- In daemon threads, swallow exceptions silently (`except Exception: pass`) so
  a transient socket error does not crash the background thread.
- For user-visible errors in the main thread, print a descriptive message:
  `print(f"  Error: {e}")`.
- Use `finally` blocks to guarantee socket cleanup:

```python
sock = socket.socket(...)
try:
    ...
except socket.timeout:
    pass
finally:
    sock.close()
```

- Never use bare `except:` (without a type).

### Docstrings

- Module-level: one-line `"""Description"""` at the top of the file.
- Classes: docstring optional for simple data-holder classes.
- Methods with non-obvious behaviour must have a docstring explaining *why*,
  not just *what* (see `keepalive_loop` for the established style).

```python
def keepalive_loop(self):
    """Send video heartbeat every 600ms + poll battery status.

    Uses a fresh ephemeral socket per request to match the app's
    behaviour observed in the pcap capture.
    """
```

### Threading

- All background threads must be **daemon threads** (`daemon=True`) so they
  exit when the main thread exits.
- Use `queue.Queue` for inter-thread frame passing; prefer `put_nowait` /
  `get_nowait` with explicit `except queue.Empty / queue.Full` to avoid
  blocking the receive loop.
- Set a bounded `maxsize` on queues to prevent unbounded memory growth.

---

## Protocol Reference

See [`AIRLOOK_PROTOCOL_ANALYSIS.md`](./AIRLOOK_PROTOCOL_ANALYSIS.md) for the
full reverse-engineered protocol specification including packet formats, byte
offsets, and frame assembly algorithm.

Key ports:

| Port | Transport | Purpose |
|------|-----------|---------|
| 50000 | UDP | Discovery & battery status |
| 8032 | UDP | Video stream + heartbeat |
| 7060 | TCP | Control (SYN only observed) |

---

## Project Structure

```
airlook-protocol/
├── src/
│   └── client.py          # Main client (AirLookClient class)
├── frames/                # Extracted sample JPEG frames
├── airlook-requests.pcap  # Original pcap capture from iOS app
├── AIRLOOK_PROTOCOL_ANALYSIS.md
├── pyproject.toml
└── uv.lock
```
