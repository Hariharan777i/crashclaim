# crashclaim
# CrashClaim

A real-time, QNX-based smart dashcam that detects a road accident automatically, saves the evidence and prepares an insurance claim without any driver input.

## How it works

1. **Detect:** an accelerometer is sampled at 100 Hz. A crash is flagged when the acceleration magnitude stays above a threshold for 2 consecutive samples, so a single pothole spike is ignored.
2. **Capture:** the last 3 seconds before impact and 3 seconds after are kept (a ring buffer holds the pre-impact data).
3. **Compile:** an incident report (JSON) is created with time, peak impact, GPS location and a telemetry CSV.
4. **Protect:** the telemetry file is hashed with SHA-256, so any later edit can be detected.
5. **Submit:** the report is placed in an `outbox/` queue and sent to the insurer API when a connection is available.

Detection uses the acceleration magnitude: `a = sqrt(ax² + ay² + az²)`, flagged when `a > THRESH_G`.

## Hardware

| Part | Purpose |
|---|---|
| Raspberry Pi 4 | Main computer, running QNX |
| MPU6050 accelerometer/gyro | Impact detection |
| [Camera module / USB camera] | Dashcam video |
| [GPS module, e.g. NEO-6M] | Crash location |
| [Power supply / car adapter] | Power |

## Wiring (MPU6050 to Raspberry Pi 4)

| MPU6050 | Raspberry Pi 4 pin |
|---|---|
| VCC | 3.3V (pin 1) |
| GND | GND (pin 6) |
| SDA | GPIO 2 / SDA1 (pin 3) |
| SCL | GPIO 3 / SCL1 (pin 5) |

[GPS module wiring: TX to GPIO 15 (pin 10), RX to GPIO 14 (pin 8), VCC and GND as per the module's datasheet.]

## Software setup

1. Install QNX on the Raspberry Pi 4 following the official QNX instructions for the board. [Add the QNX version you used.]
2. Enable and start the I2C driver so that `/dev/i2c1` exists. [Add the exact command you used.]
3. Copy `crashclaim.c` to the Pi, or cross-compile it with the QNX toolchain.

## Build and run

Simulation mode, with no hardware needed (works on any Linux/QNX machine):

```
gcc -O2 -Wall -o crashclaim crashclaim.c -lm
./crashclaim
```

This simulates normal driving, a pothole and then a crash, and writes the incident files.

On real hardware with the MPU6050:

```
qcc -DHAVE_MPU6050 -O2 -o crashclaim crashclaim.c -lm
./crashclaim
```

## Output

Each incident creates files in `incidents/` and a copy of the report in `outbox/`:

- `incident_<time>.csv`: raw telemetry (before and after impact)
- `incident_<time>.json`: the report, including peak g, GPS fix and the SHA-256 hash

## Configuration

Edit these values at the top of `crashclaim.c`:

| Setting | Default | Meaning |
|---|---|---|
| `SAMPLE_HZ` | 100 | Sensor sample rate |
| `THRESH_G` | 4.0 | Crash threshold in g (tune by experiment) |
| `CONFIRM_N` | 2 | Consecutive samples needed to confirm |
| `PRE_SAMPLES` / `POST_SAMPLES` | 300 / 300 | Data kept before and after impact |

## Project status

- [x] Crash detection with pre- and post-impact recording
- [x] Incident report and SHA-256 evidence hash
- [x] Offline outbox queue
- [ ] [Video clip saving (camera pipeline)]
- [ ] [GPS reading]
- [ ] [Uploader to the mock insurer API]
- [ ] [Web dashboard]

Update the checkboxes to match what works in your demo.

## Third-party tools and credits

- [QNX Neutrino RTOS](https://blackberry.qnx.com/) (operating system)
- [OpenCV](https://opencv.org/) (video capture and processing) [remove if not used]
- [Flask / FastAPI] and SQLite (backend and storage) [remove if not used]
- SHA-256 is implemented in `crashclaim.c` without external libraries.

All project code was written by our team during the hackathon. [Edit this line if you reused earlier work.]

## Team

[Team name] | [Member names] | [College or organisation]

## License

Released under the MIT License. See the `LICENSE` file.