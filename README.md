# AIR-Look Protocol

WiFi Ear Camera Protocol Client for Enjoy-866 device (MoLink TX816).
[Ear Wax Removal Kit Amazon Listing](https://amzn.eu/d/fW7UVjt)

## Usage

```bash
# Run live stream
uv run src/client.py

# With options
uv run src/client.py --ip 192.168.0.10 --no-display
```

## Protocol

See [AIRLOOK_PROTOCOL_ANALYSIS.md](./AIRLOOK_PROTOCOL_ANALYSIS.md) for full protocol documentation.

**Key Discoveries:**
- **Heartbeat (UDP 8032)**: Sending `99990100...` every 600ms is required to keep the stream alive.
- **Battery Status (UDP 50000)**: Polled via magic `99991710` with incremental Command IDs from a fresh source port.
- **Video (UDP 8032)**: MJPEG 640x480 with a 24-byte custom header (`0x66` magic).

## Extracted Frames

Sample JPEG frames in `frames/` directory.

## Requirements

- Python 3.11+
- OpenCV
- NumPy
