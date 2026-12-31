#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "adc_port.h"
#include "driver/gpio.h"
#include "solar_os_bq25616.h"
#include "solar_os_charger.h"

#define FAKE_REGISTRATION_MAX 4U

typedef struct {
    bool active;
    char name[SOLAR_OS_CHARGER_NAME_MAX];
    void *ctx;
} fake_registration_t;

static int levels[64];
static unsigned level_writes;
static esp_err_t level_error;
static esp_err_t direction_error;
static int configured_pins[16];
static unsigned configured_count;
static unsigned power_configs;

static fake_registration_t registrations[FAKE_REGISTRATION_MAX];
static solar_os_charger_registration_t registration;
static unsigned registration_calls;
static unsigned unregister_calls;
static esp_err_t registration_error;

static int pin_mv;
static bool calibrated;
static esp_err_t adc_error;
static bool stuck;

size_t strlcpy(char *dst, const char *src, size_t size)
{
    const size_t length = strlen(src);
    if (size > 0) {
        const size_t copy = length < size - 1 ? length : size - 1;
        memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return length;
}

esp_err_t gpio_set_level(gpio_num_t pin, uint32_t level)
{
    assert(pin >= 0 && pin < 64);
    level_writes++;
    if (level_error != ESP_OK) return level_error;
    if (!stuck) levels[pin] = (int)level;
    return ESP_OK;
}

esp_err_t gpio_set_direction(gpio_num_t pin, gpio_mode_t mode)
{
    assert(pin >= 0 && pin < 64);
    assert(mode == GPIO_MODE_INPUT_OUTPUT);
    assert(configured_count < sizeof(configured_pins) / sizeof(configured_pins[0]));
    configured_pins[configured_count++] = pin;
    return direction_error;
}

/* CE must never be held: shutdown arms the deep-sleep hold for the power latch,
 * and a held CE would keep a disabled charger off while the board is off. */
esp_err_t gpio_hold_en(gpio_num_t pin)
{
    (void)pin;
    assert(false);
    return ESP_FAIL;
}

esp_err_t adc_port_configure_pin(gpio_num_t pin, adc_atten_t atten,
                                 adc_bitwidth_t bits)
{
    assert(pin == 9 && atten == ADC_ATTEN_DB_12 && bits == ADC_BITWIDTH_12);
    power_configs++;
    return ESP_OK;
}

esp_err_t adc_port_read(gpio_num_t pin, adc_port_sample_t *sample)
{
    assert(pin == 9 && sample != NULL);
    if (adc_error != ESP_OK) return adc_error;
    *sample = (adc_port_sample_t){.voltage_mv = calibrated ? (uint16_t)pin_mv : 0U,
                                  .calibrated = calibrated};
    return ESP_OK;
}

int gpio_get_level(gpio_num_t pin)
{
    /* The input is never judged by a logic level. */
    assert(pin != 9);
    assert(pin >= 0 && pin < 64);
    return levels[pin];
}

esp_err_t solar_os_charger_register(
    const solar_os_charger_registration_t *value)
{
    assert(value != NULL && value->ops != NULL && value->ctx != NULL);
    if (registration_error != ESP_OK) return registration_error;
    for (size_t i = 0; i < FAKE_REGISTRATION_MAX; i++) {
        assert(!registrations[i].active ||
               strcmp(registrations[i].name, value->name) != 0);
    }
    for (size_t i = 0; i < FAKE_REGISTRATION_MAX; i++) {
        if (registrations[i].active) continue;
        registrations[i] = (fake_registration_t){.active = true,
                                                 .ctx = value->ctx};
        strlcpy(registrations[i].name, value->name, sizeof(registrations[i].name));
        registration = *value;
        registration_calls++;
        return ESP_OK;
    }
    assert(false);
    return ESP_ERR_NO_MEM;
}

esp_err_t solar_os_charger_unregister_owned(const char *name, const void *ctx)
{
    assert(name != NULL && ctx != NULL);
    for (size_t i = 0; i < FAKE_REGISTRATION_MAX; i++) {
        if (!registrations[i].active || strcmp(registrations[i].name, name) != 0) {
            continue;
        }
        assert(registrations[i].ctx == ctx);
        memset(&registrations[i], 0, sizeof(registrations[i]));
        unregister_calls++;
        return ESP_OK;
    }
    return ESP_ERR_NOT_FOUND;
}

static size_t registered(const char *name)
{
    for (size_t i = 0; i < FAKE_REGISTRATION_MAX; i++) {
        if (registrations[i].active && strcmp(registrations[i].name, name) == 0) {
            return i;
        }
    }
    assert(false);
    return FAKE_REGISTRATION_MAX;
}

static esp_err_t set_enabled(const char *name, bool enabled)
{
    return registration.ops->set_enabled(registrations[registered(name)].ctx,
                                         enabled);
}

static solar_os_charger_status_t read_status(const char *name)
{
    solar_os_charger_status_t status;
    assert(registration.ops->read_status(registrations[registered(name)].ctx,
                                         &status) == ESP_OK);
    return status;
}

static solar_os_expansion_binding_t pin_binding(int pin)
{
    return (solar_os_expansion_binding_t){
        .kind = SOLAR_OS_EXPANSION_BINDING_GPIO, .role = "pin", .value = pin};
}

static solar_os_expansion_binding_t active_binding(int level)
{
    return (solar_os_expansion_binding_t){
        .kind = SOLAR_OS_EXPANSION_BINDING_PARAMETER, .role = "active",
        .value = level};
}

static solar_os_expansion_binding_t power_binding(int pin)
{
    return (solar_os_expansion_binding_t){
        .kind = SOLAR_OS_EXPANSION_BINDING_ADC, .role = "power_detect",
        .value = pin};
}

static solar_os_expansion_binding_t divider_binding(int milli)
{
    return (solar_os_expansion_binding_t){
        .kind = SOLAR_OS_EXPANSION_BINDING_PARAMETER, .role = "divider",
        .value = milli};
}

static void reset(void)
{
    memset(levels, 0, sizeof(levels));
    level_writes = 0;
    level_error = ESP_OK;
    direction_error = ESP_OK;
    configured_count = 0;
    power_configs = 0;
    memset(registrations, 0, sizeof(registrations));
    registration_calls = 0;
    unregister_calls = 0;
    registration_error = ESP_OK;
    pin_mv = 2500;
    calibrated = true;
    adc_error = ESP_OK;
}

int main(void)
{
    reset();
    solar_os_expansion_binding_t bindings[] = {
        pin_binding(39), power_binding(9), active_binding(0),
        divider_binding(2000)};

    /* Malformed bindings never claim a slot or touch a pin. */
    assert(solar_os_bq25616_attach(NULL, bindings, 4) == ESP_ERR_INVALID_ARG);
    assert(solar_os_bq25616_attach("", bindings, 4) == ESP_ERR_INVALID_ARG);
    assert(solar_os_bq25616_attach("charger0", NULL, 0) == ESP_ERR_INVALID_ARG);
    assert(solar_os_bq25616_attach("charger0", bindings, 1) ==
           ESP_ERR_INVALID_ARG);
    solar_os_expansion_binding_t bad_active[] = {
        pin_binding(39), active_binding(2)};
    assert(solar_os_bq25616_attach("charger0", bad_active, 2) ==
           ESP_ERR_INVALID_ARG);
    solar_os_expansion_binding_t bad_pin[] = {
        pin_binding(-1), power_binding(9), active_binding(0),
        divider_binding(2000)};
    assert(solar_os_bq25616_attach("charger0", bad_pin, 4) ==
           ESP_ERR_INVALID_ARG);
    solar_os_expansion_binding_t unknown[] = {
        pin_binding(39), active_binding(0), divider_binding(2000),
        {.kind = SOLAR_OS_EXPANSION_BINDING_GPIO, .role = "power_detect",
         .value = 9}};
    assert(solar_os_bq25616_attach("charger0", unknown, 4) ==
           ESP_ERR_INVALID_ARG);
    /* The divider is required and must be a plausible ratio. */
    assert(solar_os_bq25616_attach("charger0", bindings, 3) ==
           ESP_ERR_INVALID_ARG);
    solar_os_expansion_binding_t bad_divider[] = {
        pin_binding(39), power_binding(9), active_binding(0),
        divider_binding(999)};
    assert(solar_os_bq25616_attach("charger0", bad_divider, 4) ==
           ESP_ERR_INVALID_ARG);
    bad_divider[3].value = 10001;
    assert(solar_os_bq25616_attach("charger0", bad_divider, 4) ==
           ESP_ERR_INVALID_ARG);
    assert(level_writes == 0 && configured_count == 0 && power_configs == 0);
    assert(registration_calls == 0);

    /* Failures while claiming the pins or the registration leave no device. */
    level_error = ESP_FAIL;
    assert(solar_os_bq25616_attach("charger0", bindings, 4) == ESP_FAIL);
    assert(registration_calls == 0 && configured_count == 0);
    level_error = ESP_OK;
    registration_error = ESP_ERR_INVALID_STATE;
    assert(solar_os_bq25616_attach("charger0", bindings, 4) ==
           ESP_ERR_INVALID_STATE);
    assert(registration_calls == 0);
    registration_error = ESP_OK;

    /* Attachment keeps charging enabled and terminates both inputs. */
    const unsigned configured_before = configured_count;
    const unsigned power_before = power_configs;
    assert(solar_os_bq25616_attach("charger0", bindings, 4) == ESP_OK);
    assert(registration_calls == 1);
    assert(strcmp(registration.name, "charger0") == 0);
    assert(strcmp(registration.driver, "bq25616") == 0);
    assert(registration.input_current_limit_ma.maximum == 0U);
    assert(registration.input_current_limit_ma.step == 1U);
    assert(registration.charge_current_ma.maximum == 0U);
    assert(registration.charge_voltage_mv.maximum == 0U);
    assert(configured_count == configured_before + 1);
    assert(configured_pins[configured_count - 1] == 39);
    assert(levels[39] == 0); /* active low: low keeps charging enabled */
    assert(power_configs == power_before + 1);

    /* Hardware-defined limits are rejected by every setter. */
    void *ctx = registrations[registered("charger0")].ctx;
    assert(registration.ops->set_charge_current(ctx, 100U) ==
           ESP_ERR_NOT_SUPPORTED);
    assert(registration.ops->set_charge_voltage(ctx, 4200U) ==
           ESP_ERR_NOT_SUPPORTED);
    assert(registration.ops->set_input_current_limit(ctx, 500U) ==
           ESP_ERR_NOT_SUPPORTED);

    /* USB present with charging enabled: input is provable, the phase is not. */
    pin_mv = 2500;
    solar_os_charger_status_t status = read_status("charger0");
    assert(status.enabled && status.input_present);
    assert(status.state == SOLAR_OS_CHARGER_STATE_UNKNOWN);
    /* /PG is not routed: an input must not be reported as a good one. */
    assert(status.telemetry_unavailable && !status.power_good);

    /* USB absent: not charging is provable from the input voltage alone. */
    pin_mv = 0;
    status = read_status("charger0");
    assert(!status.input_present && status.telemetry_unavailable);
    assert(status.state == SOLAR_OS_CHARGER_STATE_NOT_CHARGING);

    /* The input query follows the same voltage without building a full status. */
    bool present = true;
    assert(registration.ops->read_input_present(ctx, &present) == ESP_OK && !present);
    pin_mv = 2500;
    assert(registration.ops->read_input_present(ctx, &present) == ESP_OK && present);

    /* A weak supply held at the lowest VINDPM is an input, although its pin
     * voltage is under the 2475 mV that guarantee a HIGH level. */
    pin_mv = 4171 / 2;
    assert(read_status("charger0").input_present);
    /* At 3.4 V the charger has shut its input down. */
    pin_mv = 3400 / 2;
    assert(!read_status("charger0").input_present);
    /* The limit itself, scaled by the divider. */
    pin_mv = 1900;
    assert(registration.ops->read_input_present(ctx, &present) == ESP_OK && present);
    pin_mv = 1899;
    assert(registration.ops->read_input_present(ctx, &present) == ESP_OK && !present);

    /* A failed or uncalibrated reading is an error, never an absent input. */
    solar_os_charger_status_t untouched;
    adc_error = ESP_FAIL;
    assert(registration.ops->read_input_present(ctx, &present) == ESP_FAIL);
    assert(registration.ops->read_status(ctx, &untouched) == ESP_FAIL);
    adc_error = ESP_OK;
    calibrated = false;
    assert(registration.ops->read_input_present(ctx, &present) ==
           ESP_ERR_NOT_SUPPORTED);
    assert(registration.ops->read_status(ctx, &untouched) ==
           ESP_ERR_NOT_SUPPORTED);
    calibrated = true;

    /* USB present with charging disabled: the request wins. */
    pin_mv = 2500;
    assert(set_enabled("charger0", false) == ESP_OK);
    assert(levels[39] == 1);
    status = read_status("charger0");
    assert(!status.enabled && status.input_present);
    assert(status.state == SOLAR_OS_CHARGER_STATE_NOT_CHARGING);

    /* Re-enabling restores the enable level. */
    assert(set_enabled("charger0", true) == ESP_OK);
    assert(levels[39] == 0);

    /* A pad that does not follow is an error, not a silent success. */
    stuck = true;
    assert(set_enabled("charger0", false) == ESP_ERR_INVALID_STATE);
    stuck = false;
    assert(read_status("charger0").enabled);

    /* A pad that changed under the driver resynchronises the cached state. */
    levels[39] = 1; /* charging disabled behind the driver's back */
    status = read_status("charger0");
    assert(!status.enabled);
    assert(status.state == SOLAR_OS_CHARGER_STATE_NOT_CHARGING);
    assert(set_enabled("charger0", true) == ESP_OK);
    assert(levels[39] == 0);

    /* A duplicated name is refused. */
    assert(solar_os_bq25616_attach("charger0", bindings, 4) ==
           ESP_ERR_INVALID_STATE);

    /* The input voltage is required: without it absence cannot be proven. */
    solar_os_expansion_binding_t no_power[] = {
        pin_binding(41), active_binding(1), divider_binding(2000)};
    assert(solar_os_bq25616_attach("charger1", no_power, 3) == ESP_ERR_INVALID_ARG);

    /* active = 1: high enables charging. */
    solar_os_expansion_binding_t high[] = {
        pin_binding(41), power_binding(9), active_binding(1),
        divider_binding(2000)};
    assert(solar_os_bq25616_attach("charger1", high, 4) == ESP_OK);
    assert(levels[41] == 1);
    assert(set_enabled("charger1", false) == ESP_OK);
    assert(levels[41] == 0);

    /* Both slots are taken. */
    solar_os_expansion_binding_t third[] = {
        pin_binding(42), power_binding(9), active_binding(0),
        divider_binding(2000)};
    assert(solar_os_bq25616_attach("charger2", third, 4) == ESP_ERR_NO_MEM);

    /* Detaching unregisters without touching the pin and frees the slot. */
    const int level = levels[39];
    assert(solar_os_bq25616_detach("charger0") == ESP_OK);
    assert(unregister_calls == 1);
    assert(levels[39] == level);
    assert(solar_os_bq25616_detach("charger0") == ESP_ERR_NOT_FOUND);
    assert(solar_os_bq25616_detach(NULL) == ESP_ERR_INVALID_ARG);
    assert(solar_os_bq25616_attach("charger0", bindings, 4) == ESP_OK);
    assert(levels[39] == 0);
    assert(solar_os_bq25616_detach("charger1") == ESP_OK);
    assert(solar_os_bq25616_detach("charger0") == ESP_OK);
    assert(unregister_calls == 3);
    return 0;
}
