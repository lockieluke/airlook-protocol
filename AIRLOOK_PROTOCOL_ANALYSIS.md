# AIR-Look WiFi Ear Camera - Complete Protocol Analysis

**Device**: Enjoy-866 (MoLink Technology TX816 SoC)
**Resolution**: 640x480 MJPEG @ ~15fps
**Source**: pcap capture from iOS app (com.air.airlook)

---

## 1. Connection Flow

```
1. [iPhone -> 192.168.0.10:50000] UDP Discovery Request
2. [192.168.0.10 -> iPhone] UDP Discovery Response (JSON)
3. [iPhone -> 192.168.0.10:7060] TCP Control (SYN only in this pcap)
4. [iPhone -> 192.168.0.10:8032] UDP Start Stream Command
5. [192.168.0.10 -> iPhone] UDP Video Stream (MJPEG frames)
```

---

## 2. Discovery Protocol (UDP 50000)

### Request Format (24 bytes)
```
Offset  Bytes              Description
------  -----------------  -----------
0-1     99 99              Magic number
2-3     17 10 / 60 10      Message type (discover/get_info)
4-5     e2 04              Command
6-23    00 ...             Padding (zeros)
```

**Hex dump**:
```
99991710e204 00000000000000000000000000000000000000
```

### Response Format
```
Offset  Bytes              Description
------  -----------------  -----------
0-1     99 99              Magic
2-3     60 10              Message type (echoes request)
4-5     e2 04              Command (echoes request)
6-7     00 00              Status
8+      JSON payload       Device info
```

**Device Info JSON**:
```json
{
  "factory": false,
  "soc": "TX816",
  "ssid_head": "Enjoy-",
  "brand": "Enjoy",
  "model": "Enjoy-866",
  "hardware": "1.0.0",
  "firmware": "1.0.0",
  "fw_date": "Nov 13 2024 16:20:45",
  "mac": "86d78d3f6e88",
  "stream_type": "MJPEG",
  "rotate_angle": 0,
  "manufacturer": "MoLink Technology",
  "device_mode": 1,
  "has_ble": true
}
```

---

## 3. Control & Status Protocol (UDP 50000)

### 3.1 Status Polling (Battery/Voltage)
To get the battery level and voltage, the client must send a request every ~1.8s.

**Request Format (24 bytes)**:
```
Offset  Bytes              Description
------  -----------------  -----------
0-1     99 99              Magic number
2-3     17 10              Message type (GET_STATUS)
4-5     XX XX              Command ID (Little Endian counter)
6-23    00 ...             Padding (zeros)
```

**Response Format**:
The device echoes the first 4 bytes and provides a binary payload.
```
Offset  Size  Description
------  ----  -----------
0-5     6     Echoed header (Magic + Type + CmdID)
6-7     2     Unknown
8-9     2     Voltage in mV (Little Endian u16, e.g., 0xD5 0x0F = 4053mV)
10-15   6     Unknown
16      1     Battery Percentage (u8, 0-100)
17-23   7     Unknown
```

*Note: The device responds to the source port of the request. The official app uses a fresh ephemeral port for every status request.*

### 3.2 SETCMD Format (Legacy/Other)
Used for settings and other control tasks.
```
Offset  Bytes                 Description
------  --------------------  -----------
0-5     53 45 54 43 4d 44     "SETCMD" ASCII
6-7     XX XX                 Command ID (little endian)
8-9     LL LL                 Parameter length (big endian)
10-13   DD DD DD DD           Parameter data
```

### RETCMD Response
```
Offset  Bytes                 Description
------  --------------------  -----------
0-5     52 45 54 43 4d 44     "RETCMD" ASCII
6-7     XX XX                 Command ID (echo)
8-9     SS SS                 Status (big endian)
10-13   DD DD DD DD           Response data
```

### Command IDs
| ID | Value | Description |
|----|-------|-------------|
| Start Preview | 0x04e8 (1256) | Start video stream |
| Stop Preview | 0x04e9 (1257) | Stop video stream |
| Resolution | 0x04ea (1258) | Change resolution |
| Keepalive | 0x04eb-0x04f0 | Heartbeat messages |

**Start Preview Hex**:
```
534554434d44 e804 0000 9000 0400 00000000
```

---

## 4. Video Stream Protocol (UDP 8032)

### Start Streaming Command (24 bytes)
```
Offset  Bytes              Description
------  -----------------  -----------
0-3     99 99 01 00        Magic + command
4-23    00 ...             Zeros
```

**Hex dump**:
```
99990100 00000000000000000000000000000000000000000000
```

### Video Heartbeat (UDP 8032)
Without a heartbeat, the device stops streaming after exactly 71-73 frames.
**Requirement**: Send the `Start Streaming Command` (99 99 01 00...) every **600ms** to the video port (8032).

### Video Packet Header (24 bytes)
```
Offset  Size  Field         Description
------  ----  -----------   -----------
0       1     magic         Always 0x66 ('f')
1       1     type          Packet type (01=SOI, 03=CONT, 02=EOI)
2       2     stream_id     Stream ID (big endian)
4       2     frame_id      Frame counter (big endian)
6       6     reserved      Zeros
12      2     seq_num       Sequence in frame (big endian)
14      2     payload_size  Payload bytes (big endian)
16      4     timestamp     Timestamp (big endian)
20      4     reserved       Zeros
24      var   payload       JPEG data
```

**First packet (SOI) hex dump**:
```
Header (24 bytes):
66 01 01 01 6c 76 00 00 00 00 00 00 00 00 9c 05 1c 5b ee 00 00 00 00 00

Payload start (JPEG):
ff d8 ff db 00 84 00 09 06 06 08 06 05 09 08 08 08 0a 0a 09 0b 0d 17...
```

### Packet Types
| Type | Name | Description |
|------|------|-------------|
| 0x01 | SOI | Start of Image - first packet, payload starts with FFD8 |
| 0x03 | CONT | Continuation - middle packets |
| 0x02 | EOI | End of Image - last packet, payload ends with FFD9 |

### Frame Assembly Algorithm
```python
def assemble_frame(packets):
    frame_data = b''
    for pkt in packets:
        if len(pkt) < 24: continue
        header = pkt[:24]
        payload = pkt[24:]
        
        pkt_type = pkt[1]
        
        if pkt_type == 0x01:  # SOI - start new frame
            frame_data = payload
        elif pkt_type == 0x03:  # CONT - append
            frame_data += payload
        elif pkt_type == 0x02:  # EOI - complete
            frame_data += payload
            # Extract valid JPEG
            start = frame_data.find(b'\xff\xd8')
            end = frame_data.rfind(b'\xff\xd9')
            if start >= 0 and end > start:
                return frame_data[start:end+2]
    return None
```

---

## 5. Frame Statistics

From pcap analysis:
- **Total video packets**: 3031
- **Complete frames**: 157
- **Frame size range**: 16KB - 41KB (avg ~30KB)
- **Packets per frame**: 12-22 (avg ~19)
- **Payload per packet**: 1436 bytes (last packet smaller)
- **Video resolution**: 640x480
- **Color space**: YCbCr (JPEG baseline, 3 components)

---

## 6. Key Byte Sequences

```
Discovery Request:  99991710e204 + 18 zero bytes
Discovery Response: 99996010e204 + JSON payload
Start Stream:       99990100 + 20 zero bytes
Video SOI:          66 01 ... + payload starting with FF D8
Video CONT:         66 03 ...
Video EOI:          66 02 ... + payload ending with FF D9
SETCMD:             53 45 54 43 4d 44 ("SETCMD")
RETCMD:             52 45 54 43 4d 44 ("RETCMD")
```

---

## 7. Sample Frames

Extracted to `/tmp/airlook_frames/`:
```
frame_000.jpg: JPEG 640x480, 18KB (13 packets)
frame_001.jpg: JPEG 640x480, 30KB (21 packets)
frame_002.jpg: JPEG 640x480, 24KB (17 packets)
...
```

---

## 8. Implementation Notes

1. **Discovery**: Send UDP to port 50000, parse JSON response
2. **Start Stream**: Send magic bytes to UDP 8032
3. **Receive Video**: Bind to UDP 8032, reassemble packets by frame_id
4. **Frame Boundaries**: 
   - SOI (type=0x01): New frame starts
   - EOI (type=0x02): Frame complete
5. **JPEG Extraction**: Find FFD8 start and FFD9 end markers
6. **Keepalive**: Periodic SETCMD to port 50000 (every ~1s)

---

## 9. Python Client Usage

```bash
# Install dependencies
pip install opencv-python

# Run client
python airlook_client.py --ip 192.168.0.10

# Record frames
python airlook_client.py --ip 192.168.0.10 --record

# Stream for 30 seconds
python airlook_client.py --ip 192.168.0.10 --duration 30
```

---

## 10. Troubleshooting

| Issue | Solution |
|-------|----------|
| No discovery response | Check WiFi connection to device AP |
| No video after start | Device may need TCP handshake on port 7060 |
| Corrupted frames | Check packet loss, increase receive buffer |
| Low framerate | MJPEG at ~15fps is normal for this device |

---

**Analysis Date**: 2026-04-01
**Tools**: Wireshark, tshark, Python
