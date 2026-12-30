/*
 * Embedded applications as the attested function (POX_APP):
 *   syringe     OpenSyringePump bolus() (manimino/OpenSyringePump @3b0604b)
 *   temp        DHT22-style sensor read
 *   ultrasonic  HC-SR04-style ranger
 * Pins drive the board LEDs; sensor inputs replay a recorded waveform.
 * Output: 8 bytes. Self-contained NS code: no secure calls, no kernel
 * waits, DWT busy-waits only.
 */

#ifdef POX_APP

#include <zephyr/kernel.h>
#include <zephyr/init.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/gpio.h>
#include <cmsis_core.h>
#include <stdint.h>
#include <string.h>

/* ---- timing: DWT cycle counter busy-waits ------------------------- */

#define CYC_PER_US (CONFIG_SYS_CLOCK_HW_CYCLES_PER_SEC / 1000000u)

static inline uint32_t now_cyc(void)
{
    return DWT->CYCCNT;
}

static inline uint32_t elapsed_us(uint32_t since)
{
    return (now_cyc() - since) / CYC_PER_US;
}

static void delay_us(uint32_t us)
{
    uint32_t t0 = now_cyc();
    uint32_t n  = us * CYC_PER_US;

    while ((now_cyc() - t0) < n) {
    }
}

/* ---- pins: board LEDs stand in for STEP / DIR / TRIG / DATA ------- */

#define PIN_OR_NONE(a) COND_CODE_1(DT_NODE_HAS_STATUS(DT_ALIAS(a), okay), \
    (GPIO_DT_SPEC_GET(DT_ALIAS(a), gpios)), ({0}))

static const struct gpio_dt_spec pin_a = PIN_OR_NONE(led0);
static const struct gpio_dt_spec pin_b = PIN_OR_NONE(led1);

static inline void pin_write(const struct gpio_dt_spec *p, int v)
{
    if (p->port != NULL) {
        (void)gpio_pin_set_raw(p->port, p->pin, v);
    }
}

static int apps_init(void)
{
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;

    if (pin_a.port != NULL && device_is_ready(pin_a.port)) {
        (void)gpio_pin_configure_dt(&pin_a, GPIO_OUTPUT_INACTIVE);
    }
    if (pin_b.port != NULL && device_is_ready(pin_b.port)) {
        (void)gpio_pin_configure_dt(&pin_b, GPIO_OUTPUT_INACTIVE);
    }
    return 0;
}
SYS_INIT(apps_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);

static int32_t input_word(const uint8_t *input, uint32_t input_len,
                          int32_t dflt)
{
    int32_t v = dflt;

    if (input != NULL && input_len >= sizeof(v)) {
        memcpy(&v, input, sizeof(v));
    }
    return v;
}

/* =================================================================== */
#if defined(POX_APP_SYRINGE)
#define SYRINGE_VOLUME_ML        30.0
#define SYRINGE_BARREL_LENGTH_MM 80.0
#define THREADED_ROD_PITCH       1.25
#define STEPS_PER_REVOLUTION     200.0
#define MICROSTEPS_PER_STEP      16.0
#define SPEED_MICROSECONDS_DELAY 100
#define MAX_BOLUS_UL             100   /* bound F's runtime per request */

enum { PUSH, PULL };

static const long ustepsPerML =
    (long)((MICROSTEPS_PER_STEP * STEPS_PER_REVOLUTION *
            SYRINGE_BARREL_LENGTH_MM) /
           (SYRINGE_VOLUME_ML * THREADED_ROD_PITCH));

static long stepperPos;
static float mLUsed;

#define motorStepPin (&pin_a)
#define motorDirPin  (&pin_b)

static long bolus(float mLBolus, int direction)
{
    long steps = (long)(mLBolus * ustepsPerML);

    if (direction == PUSH) {
        pin_write(motorDirPin, 1);
        mLUsed += mLBolus;
    } else {
        pin_write(motorDirPin, 0);
        mLUsed = (mLUsed - mLBolus > 0) ? mLUsed - mLBolus : 0;
    }

    for (long i = 0; i < steps; i++) {
        pin_write(motorStepPin, 1);
        delay_us(SPEED_MICROSECONDS_DELAY);
        pin_write(motorStepPin, 0);
        delay_us(SPEED_MICROSECONDS_DELAY);
    }
    stepperPos += (direction == PUSH) ? steps : -steps;
    return steps;
}

static void app_run(const uint8_t *in, uint32_t in_len, int32_t out[2])
{
    int32_t ul = input_word(in, in_len, 10);

    /* F reads no NS state but its input: start from a known position,
     * so the attested output depends only on the attested input. */
    stepperPos = 0;
    mLUsed = 0.0f;

    if (ul < 0) {
        ul = 0;
    }
    if (ul > MAX_BOLUS_UL) {
        ul = MAX_BOLUS_UL;
    }
    out[0] = (int32_t)bolus((float)ul / 1000.0f, PUSH);
    out[1] = (int32_t)stepperPos;
}

/* =================================================================== */
#elif defined(POX_APP_TEMP)
/* Emulated DHT22 frame: 65.2 %RH, 23.5 degC. */
static const uint8_t dht_frame[5] = {
    0x02, 0x8C, 0x00, 0xEB, (uint8_t)(0x02 + 0x8C + 0x00 + 0xEB)
};

static uint32_t line_t0;

static int line_level(void)
{
    uint32_t t = elapsed_us(line_t0);

    if (t < 30)  return 1;
    t -= 30;
    if (t < 80)  return 0;
    t -= 80;
    if (t < 80)  return 1;
    t -= 80;
    for (int i = 0; i < 40; i++) {
        uint32_t hi = (dht_frame[i / 8] & (0x80u >> (i % 8))) ? 70u : 26u;

        if (t < 50)  return 0;
        t -= 50;
        if (t < hi)  return 1;
        t -= hi;
    }
    return (t < 50) ? 0 : 1;
}

/* Wait while the line is at `level`; return the time spent, or -1. */
static int32_t wait_while(int level, uint32_t timeout_us)
{
    uint32_t t0 = now_cyc();

    while (line_level() == level) {
        if (elapsed_us(t0) > timeout_us) {
            return -1;
        }
    }
    return (int32_t)elapsed_us(t0);
}

#define dataPin (&pin_a)

static int dht_read(uint8_t data[5])
{
    pin_write(dataPin, 0);
    delay_us(1100);
    pin_write(dataPin, 1);
    line_t0 = now_cyc();

    if (wait_while(1, 100) < 0) return -1;   /* host release   */
    if (wait_while(0, 100) < 0) return -2;   /* sensor low 80  */
    if (wait_while(1, 100) < 0) return -3;   /* sensor high 80 */

    memset(data, 0, 5);
    for (int i = 0; i < 40; i++) {
        if (wait_while(0, 100) < 0) return -4;
        int32_t hi = wait_while(1, 100);

        if (hi < 0) return -5;
        data[i / 8] <<= 1;
        if (hi > 40) {
            data[i / 8] |= 1;
        }
    }
    uint8_t sum = (uint8_t)(data[0] + data[1] + data[2] + data[3]);

    return (sum == data[4]) ? 0 : -6;
}

static void app_run(const uint8_t *in, uint32_t in_len, int32_t out[2])
{
    uint8_t d[5];

    (void)in;
    (void)in_len;
    if (dht_read(d) != 0) {
        out[0] = -1;
        out[1] = -1;
        return;
    }
    int32_t t = (int32_t)(((d[2] & 0x7F) << 8) | d[3]);

    out[0] = (d[2] & 0x80) ? -t : t;
    out[1] = (int32_t)((d[0] << 8) | d[1]);
}

/* =================================================================== */
#elif defined(POX_APP_ULTRASONIC)
/* Emulated ranger: target at 50 cm. */
#define ECHO_DELAY_US  460u
#define ECHO_WIDTH_US  2900u
#define PULSEIN_TIMEOUT_US 30000u

static uint32_t line_t0;

static int line_level(void)
{
    uint32_t t = elapsed_us(line_t0);

    return (t >= ECHO_DELAY_US && t < ECHO_DELAY_US + ECHO_WIDTH_US);
}

/* Arduino pulseIn(pin, HIGH, timeout). */
static int32_t pulse_in_high(uint32_t timeout_us)
{
    uint32_t t0 = now_cyc();

    while (line_level() == 1) {          /* previous pulse */
        if (elapsed_us(t0) > timeout_us) return 0;
    }
    while (line_level() == 0) {          /* wait for start */
        if (elapsed_us(t0) > timeout_us) return 0;
    }
    uint32_t start = now_cyc();

    while (line_level() == 1) {          /* measure width */
        if (elapsed_us(t0) > timeout_us) return 0;
    }
    return (int32_t)elapsed_us(start);
}

#define trigPin (&pin_a)

static void app_run(const uint8_t *in, uint32_t in_len, int32_t out[2])
{
    (void)in;
    (void)in_len;

    pin_write(trigPin, 0);
    delay_us(2);
    pin_write(trigPin, 1);
    delay_us(10);
    pin_write(trigPin, 0);
    line_t0 = now_cyc();

    int32_t duration = pulse_in_high(PULSEIN_TIMEOUT_US);

    out[0] = duration / 29 / 2;
    out[1] = duration;
}

#else
#error "POX_APP needs POX_APP_SYRINGE, POX_APP_TEMP or POX_APP_ULTRASONIC"
#endif

/* ---- the attested function ---------------------------------------- */

int sample_function1(uint8_t *input, uint32_t input_len,
                     uint8_t *output, uint32_t *output_len)
{
    int32_t out[2];

    /* output_len is Secure memory: never dereference. */
    (void)output_len;

    if (output == NULL) {
        return -1;
    }
    app_run(input, input_len, out);
    memcpy(output, out, sizeof(out));
    return 0;
}

#endif /* POX_APP */
