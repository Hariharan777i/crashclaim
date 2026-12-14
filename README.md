# crashclaim
/*
 * CrashClaim - crash detection core (C)
 *
 * What this does:
 *   1. Samples an accelerometer at 100 Hz.
 *   2. Keeps the last PRE_SAMPLES readings in a ring buffer (pre-impact data).
 *   3. Detects a crash: acceleration magnitude above THRESH_G for
 *      CONFIRM_N consecutive samples (one-sample pothole spikes are ignored).
 *   4. Keeps recording for POST_SAMPLES more samples after impact.
 *   5. Writes telemetry CSV + JSON incident report, with a SHA-256 hash of
 *      the CSV so the evidence is tamper-evident.
 *   6. Drops the report into an outbox/ folder (offline queue). A separate
 *      uploader sends it to the insurer API when a connection exists.
 *
 * Build (simulation, runs on any Linux/QNX box, no hardware needed):
 *     gcc -O2 -Wall -o crashclaim crashclaim.c -lm
 *
 * Build for a real MPU6050 on QNX (see notes at read_accel_mpu6050):
 *     qcc -DHAVE_MPU6050 -O2 -o crashclaim crashclaim.c -lm
 *
 * Run:
 *     ./crashclaim
 */

#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_MPU6050
#include <fcntl.h>
#include <devctl.h>
#include <hw/i2c.h>
#endif

/* ---------- configuration (tune these by experiment) ---------- */
#define SAMPLE_HZ     100
#define PRE_SAMPLES   300      /* 3 s before impact  */
#define POST_SAMPLES  300      /* 3 s after impact   */
#define THRESH_G      4.0f     /* crash threshold in g */
#define CONFIRM_N     2        /* consecutive samples above threshold */
#define INCIDENT_DIR  "incidents"
#define OUTBOX_DIR    "outbox"

typedef struct {
    double t;                  /* seconds since program start */
    float  ax, ay, az;         /* g */
    float  mag;                /* sqrt(ax^2 + ay^2 + az^2) */
} sample_t;

/* ======================================================================
 * SHA-256 (small self-contained implementation, no external libraries)
 * ====================================================================== */
typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t  buf[64];
    size_t   n;
} sha256_t;

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(sha256_t *s, const uint8_t *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4*i] << 24) | ((uint32_t)p[4*i+1] << 16) |
               ((uint32_t)p[4*i+2] << 8) | (uint32_t)p[4*i+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (i = 0; i < 64; i++) {
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void sha256_init(sha256_t *s)
{
    static const uint32_t init[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    memcpy(s->h, init, sizeof init);
    s->total = 0;
    s->n = 0;
}

static void sha256_update(sha256_t *s, const uint8_t *data, size_t len)
{
    s->total += len;
    while (len > 0) {
        size_t take = 64 - s->n;
        if (take > len) take = len;
        memcpy(s->buf + s->n, data, take);
        s->n += take; data += take; len -= take;
        if (s->n == 64) { sha256_block(s, s->buf); s->n = 0; }
    }
}

static void sha256_final(sha256_t *s, char hex[65])
{
    uint64_t bits = s->total * 8;
    uint8_t pad = 0x80, zero = 0, lenbuf[8];
    int i;
    {
        uint64_t saved = s->total;
        sha256_update(s, &pad, 1);
        while (s->n != 56) sha256_update(s, &zero, 1);
        for (i = 0; i < 8; i++) lenbuf[i] = (uint8_t)(bits >> (56 - 8*i));
        sha256_update(s, lenbuf, 8);
        s->total = saved;
    }
    for (i = 0; i < 8; i++) snprintf(hex + 8*i, 9, "%08x", s->h[i]);
    hex[64] = '\0';
}

static int sha256_file(const char *path, char hex[65])
{
    sha256_t s;
    uint8_t buf[4096];
    size_t r;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    sha256_init(&s);
    while ((r = fread(buf, 1, sizeof buf, f)) > 0) sha256_update(&s, buf, r);
    fclose(f);
    sha256_final(&s, hex);
    return 0;
}

/* ======================================================================
 * Sensor layer
 * ====================================================================== */
static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

#ifdef HAVE_MPU6050
/*
 * MPU6050 over I2C on QNX (Raspberry Pi 4).
 * NOTE: the exact i2c devctl structure fields and the device path
 * (/dev/i2c1) depend on your QNX version and BSP. Check the QNX
 * "I2C resource manager" docs and adjust if your headers differ.
 * MPU6050 address is 0x68 (AD0 low). Range is set to +-16 g
 * (2048 LSB/g) so crash-level impacts do not saturate immediately.
 */
#define MPU_ADDR      0x68
#define MPU_PWR_MGMT  0x6B
#define MPU_ACCEL_CFG 0x1C
#define MPU_ACCEL_OUT 0x3B
#define LSB_PER_G     2048.0f

static int i2c_fd = -1;

static int i2c_write_reg(uint8_t reg, uint8_t val)
{
    struct { i2c_send_t hdr; uint8_t buf[2]; } m;
    m.hdr.slave.addr = MPU_ADDR;
    m.hdr.slave.fmt  = I2C_ADDRFMT_7BIT;
    m.hdr.len  = 2;
    m.hdr.stop = 1;
    m.buf[0] = reg; m.buf[1] = val;
    return devctl(i2c_fd, DCMD_I2C_SEND, &m, sizeof m.hdr + 2, NULL);
}

static int i2c_read_regs(uint8_t reg, uint8_t *out, int len)
{
    struct { i2c_sendrecv_t hdr; uint8_t buf[16]; } m;
    int rc;
    m.hdr.slave.addr = MPU_ADDR;
    m.hdr.slave.fmt  = I2C_ADDRFMT_7BIT;
    m.hdr.send_len = 1;
    m.hdr.recv_len = len;
    m.hdr.stop = 1;
    m.buf[0] = reg;
    rc = devctl(i2c_fd, DCMD_I2C_SENDRECV, &m, sizeof m.hdr + len, NULL);
    if (rc == 0) memcpy(out, m.buf, len);
    return rc;
}

static int sensor_init(void)
{
    i2c_fd = open("/dev/i2c1", O_RDWR);
    if (i2c_fd < 0) { perror("open /dev/i2c1"); return -1; }
    if (i2c_write_reg(MPU_PWR_MGMT, 0x00) != 0) return -1;   /* wake up */
    if (i2c_write_reg(MPU_ACCEL_CFG, 0x18) != 0) return -1;  /* +-16 g  */
    return 0;
}

static int read_accel(float *ax, float *ay, float *az)
{
    uint8_t b[6];
    if (i2c_read_regs(MPU_ACCEL_OUT, b, 6) != 0) return -1;
    *ax = (int16_t)((b[0] << 8) | b[1]) / LSB_PER_G;
    *ay = (int16_t)((b[2] << 8) | b[3]) / LSB_PER_G;
    *az = (int16_t)((b[4] << 8) | b[5]) / LSB_PER_G;
    return 0;
}

#else /* ---- simulation: normal driving, a pothole, then a crash ---- */

static int sensor_init(void)
{
    srand(42);
    return 0;
}

static float noise(float amp)
{
    return amp * ((float)rand() / RAND_MAX - 0.5f) * 2.0f;
}

static int read_accel(float *ax, float *ay, float *az)
{
    static long n = 0;
    double t = (double)n++ / SAMPLE_HZ;
    *ax = noise(0.05f);
    *ay = noise(0.05f);
    *az = 1.0f + noise(0.05f);                 /* gravity */
    if (t >= 2.0 && t < 2.0 + 1.0 / SAMPLE_HZ) /* pothole: 1 sample, 3 g */
        *az += 2.0f;
    if (t >= 5.0 && t < 5.05) {                /* crash: ~5 samples, ~9 g */
        *ax += 8.0f - (float)(t - 5.0) * 40.0f;
        *az += 2.0f;
    }
    return 0;
}
#endif

/* GPS placeholder: replace with your GPS module parser (NMEA over UART). */
static int get_gps(double *lat, double *lon)
{
    *lat = 0.0; *lon = 0.0;
    return 0;      /* 0 = no fix */
}

/* Camera placeholder: start your capture pipeline's "save last N seconds"
 * here (e.g. your OpenCV/GStreamer ring buffer) and return the clip path. */
static int save_video_clip(const char *dest_path)
{
    (void)dest_path;
    return -1;     /* -1 = not implemented yet */
}

/* ======================================================================
 * Incident handling
 * ====================================================================== */
static void iso_time(char *out, size_t n)
{
    time_t t = time(NULL);
    struct tm tmv;
    gmtime_r(&t, &tmv);
    strftime(out, n, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

static int write_incident(const sample_t *ev, int count, float peak,
                          double t_impact)
{
    char stamp[32], csv[128], json[128], outbox[128], hash[65], when[32];
    char clip[128];
    double lat, lon;
    int fix, i, has_clip;
    FILE *f;

    mkdir(INCIDENT_DIR, 0755);
    mkdir(OUTBOX_DIR, 0755);
    snprintf(stamp, sizeof stamp, "%ld", (long)time(NULL));
    snprintf(csv,  sizeof csv,  INCIDENT_DIR "/incident_%s.csv", stamp);
    snprintf(json, sizeof json, INCIDENT_DIR "/incident_%s.json", stamp);
    snprintf(outbox, sizeof outbox, OUTBOX_DIR "/incident_%s.json", stamp);
    snprintf(clip, sizeof clip, INCIDENT_DIR "/incident_%s.mp4", stamp);

    f = fopen(csv, "w");
    if (!f) { perror("fopen csv"); return -1; }
    fprintf(f, "t_s,ax_g,ay_g,az_g,mag_g\n");
    for (i = 0; i < count; i++)
        fprintf(f, "%.3f,%.3f,%.3f,%.3f,%.3f\n",
                ev[i].t, ev[i].ax, ev[i].ay, ev[i].az, ev[i].mag);
    fclose(f);

    has_clip = (save_video_clip(clip) == 0);
    if (sha256_file(csv, hash) != 0) { perror("hash"); return -1; }
    fix = get_gps(&lat, &lon);
    iso_time(when, sizeof when);

    f = fopen(json, "w");
    if (!f) { perror("fopen json"); return -1; }
    fprintf(f,
        "{\n"
        "  \"event\": \"collision_detected\",\n"
        "  \"detected_at_utc\": \"%s\",\n"
        "  \"peak_acceleration_g\": %.2f,\n"
        "  \"threshold_g\": %.1f,\n"
        "  \"impact_time_s\": %.2f,\n"
        "  \"samples\": %d,\n"
        "  \"sample_rate_hz\": %d,\n"
        "  \"gps_fix\": %s,\n"
        "  \"latitude\": %.6f,\n"
        "  \"longitude\": %.6f,\n"
        "  \"telemetry_file\": \"%s\",\n"
        "  \"telemetry_sha256\": \"%s\",\n"
        "  \"video_file\": %s%s%s,\n"
        "  \"status\": \"queued\"\n"
        "}\n",
        when, peak, THRESH_G, t_impact, count, SAMPLE_HZ,
        fix ? "true" : "false", lat, lon, csv, hash,
        has_clip ? "\"" : "", has_clip ? clip : "null", has_clip ? "\"" : "");
    fclose(f);

    /* Offline queue: copy the report into outbox/ for the uploader. */
    {
        FILE *in = fopen(json, "rb"), *out = fopen(outbox, "wb");
        char buf[1024];
        size_t r;
        if (in && out)
            while ((r = fread(buf, 1, sizeof buf, in)) > 0) fwrite(buf, 1, r, out);
        if (in) fclose(in);
        if (out) fclose(out);
    }

    printf("Incident saved:\n  %s\n  %s\n  queued: %s\n  sha256: %s\n",
           csv, json, outbox, hash);
    return 0;
}

/* ======================================================================
 * Main loop
 * ====================================================================== */
int main(void)
{
    static sample_t ring[PRE_SAMPLES];
    static sample_t ev[PRE_SAMPLES + POST_SAMPLES];
    long head = 0, total = 0;       /* head = next write slot */
    int above = 0, i;
    struct timespec tick = { 0, 1000000000L / SAMPLE_HZ };
    double t0;

    if (sensor_init() != 0) {
        fprintf(stderr, "Sensor init failed\n");
        return 1;
    }
    t0 = now_s();
    printf("CrashClaim running: %d Hz, threshold %.1f g, confirm %d samples\n",
           SAMPLE_HZ, THRESH_G, CONFIRM_N);

    for (;;) {
        sample_t s;
        if (read_accel(&s.ax, &s.ay, &s.az) != 0) {
            fprintf(stderr, "sensor read error\n");
            nanosleep(&tick, NULL);
            continue;
        }
        s.mag = sqrtf(s.ax*s.ax + s.ay*s.ay + s.az*s.az);
        s.t = now_s() - t0;

        ring[head] = s;
        head = (head + 1) % PRE_SAMPLES;
        total++;

        above = (s.mag > THRESH_G) ? above + 1 : 0;

        if (above >= CONFIRM_N) {
            int n = 0, avail = (total < PRE_SAMPLES) ? (int)total : PRE_SAMPLES;
            long start = (head - avail + PRE_SAMPLES) % PRE_SAMPLES;
            float peak = 0.0f;
            double t_impact = s.t;

            printf("COLLISION detected at t=%.2f s (%.1f g)\n", s.t, s.mag);

            for (i = 0; i < avail; i++)           /* pre-impact, oldest first */
                ev[n++] = ring[(start + i) % PRE_SAMPLES];

            for (i = 0; i < POST_SAMPLES; i++) {  /* keep recording after */
                sample_t p;
                nanosleep(&tick, NULL);
                if (read_accel(&p.ax, &p.ay, &p.az) != 0) continue;
                p.mag = sqrtf(p.ax*p.ax + p.ay*p.ay + p.az*p.az);
                p.t = now_s() - t0;
                ev[n++] = p;
            }
            for (i = 0; i < n; i++)
                if (ev[i].mag > peak) peak = ev[i].mag;

            write_incident(ev, n, peak, t_impact);
            return 0;       /* prototype: one incident, then exit */
        }
        nanosleep(&tick, NULL);
    }
}