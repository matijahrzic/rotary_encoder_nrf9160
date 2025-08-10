#include <zephyr/kernel.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys_clock.h>
#include <zephyr/devicetree.h>
#include <zephyr/device.h>
#include <stdio.h>
#include <string.h>
#include <zephyr/net/socket.h>

#include <zephyr/drivers/i2c.h>
#include <zephyr/logging/log.h>
#include <modem/nrf_modem_lib.h>
#include <modem/lte_lc.h>
#include <modem/modem_key_mgmt.h>
#include <zephyr/drivers/pwm.h>
#include <stdbool.h>
// PWM demo thread for GPIO 5 (pwm_led0)
#define PWM_THREAD_STACK_SIZE 1024
#define PWM_THREAD_PRIORITY 8
K_THREAD_STACK_DEFINE(pwm_thread_stack, PWM_THREAD_STACK_SIZE);
static struct k_thread pwm_thread_data;

static const struct pwm_dt_spec pwm_led0 = PWM_DT_SPEC_GET(DT_ALIAS(pwm_led0));
volatile int current_duty_step = 1;

void pwm_demo_thread(void *a, void *b, void *c)
{
    int ret;
    printk("PWM duty cycle mijenja se od 0.1 do 1.0 i nazad svakih 30 sekundi\n");

    if (!pwm_is_ready_dt(&pwm_led0)) {
        printk("Error: PWM device %s is not ready\n", pwm_led0.dev->name);
        return;
    }

    const uint32_t period_ns = 500000; // 2 kHz
    int duty_step = 1;
    int direction = 1; // 1 = gore, -1 = dolje
    while (1) {
        float duty = duty_step / 10.0f;
        current_duty_step = duty_step;
        uint32_t pulse_ns = (uint32_t)(period_ns * duty);
        ret = pwm_set_dt(&pwm_led0, period_ns, pulse_ns);
        if (ret) {
            printk("Error %d: failed to set PWM (duty %.1f)\n", ret, duty);
            return;
        }
        printk("Set duty cycle: %.1f (pulse: %u ns, period: %u ns)\n", duty, pulse_ns, period_ns);

        k_sleep(K_SECONDS(30));

        duty_step += direction;
        if (duty_step >= 10) {
            duty_step = 10;
            direction = -1;
        } else if (duty_step <= 1) {
            duty_step = 1;
            direction = 1;
        }
    }
}


// Global buffers for JSON and HTTP
static char json_buf[16384];
static char http_buf[16384];

// Globalna baza Unix vremena i uptime-a
uint64_t snapshot_unix_time_base = 0;
uint64_t snapshot_uptime_base = 0;
static bool ntp_time_synced = false;

LOG_MODULE_REGISTER(main, LOG_LEVEL_INF);

#define SERVER_HOST "api.razbijacvalova.com"
#define SERVER_PORT 443
#define SERVER_PATH "/data"
#define TLS_SEC_TAG 42

// Minimalni TLS handshake test na port 443
static void test_tls_handshake(void) {
    struct addrinfo *res;
    struct addrinfo hints = {
        .ai_family = AF_INET,
        .ai_socktype = SOCK_STREAM
    };
    int err = getaddrinfo(SERVER_HOST, NULL, &hints, &res);
    if (err) {
        printk("DNS lookup fail: %d\n", err);
        return;
    }
    ((struct sockaddr_in *)res->ai_addr)->sin_port = htons(SERVER_PORT);

    int sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TLS_1_2);
    if (sock < 0) {
        printk("TLS socket() fail: %d\n", errno);
        freeaddrinfo(res);
        return;
    }

    // SNI (Server Name Indication)
    err = setsockopt(sock, SOL_TLS, TLS_HOSTNAME, SERVER_HOST, strlen(SERVER_HOST));
    if (err) {
        printk("setsockopt(TLS_HOSTNAME) fail: %d\n", errno);
        close(sock);
        freeaddrinfo(res);
        return;
    }
    // Uvijek koristi CA certifikat za tvoj server
    nrf_sec_tag_t sec_tag_list[] = { TLS_SEC_TAG };
    err = setsockopt(sock, SOL_TLS, TLS_SEC_TAG_LIST, sec_tag_list, sizeof(sec_tag_list));
    if (err) {
        printk("setsockopt(TLS_SEC_TAG_LIST) fail: %d\n", errno);
        close(sock);
        freeaddrinfo(res);
        return;
    }

    printk("Pokusavam TLS connect() na %s:%d ...\n", SERVER_HOST, SERVER_PORT);
    err = connect(sock, res->ai_addr, sizeof(struct sockaddr_in));
    freeaddrinfo(res);
    if (err) {
        printk("TLS connect() fail: %d (errno=%d)\n", err, errno);
        close(sock);
        return;
    }
    printk("TLS handshake OK!\n");
    close(sock);
}

// Test TCP connect na port 443 bez TLS
static void test_tcp_connect(void) {
    struct addrinfo *res;
    struct addrinfo hints = {
        .ai_family = AF_INET,
        .ai_socktype = SOCK_STREAM
    };
    int err = getaddrinfo(SERVER_HOST, NULL, &hints, &res);
    if (err) {
        printk("DNS lookup fail: %d\n", err);
        return;
    }
    ((struct sockaddr_in *)res->ai_addr)->sin_port = htons(SERVER_PORT);

    int sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0) {
        printk("socket() fail: %d\n", errno);
        freeaddrinfo(res);
        return;
    }

    printk("Pokusavam connect() na %s:%d ...\n", SERVER_HOST, SERVER_PORT);
    err = connect(sock, res->ai_addr, sizeof(struct sockaddr_in));
    freeaddrinfo(res);
    if (err) {
        printk("connect() fail: %d (errno=%d)\n", err, errno);
        close(sock);
        return;
    }
    printk("TCP connect() OK!\n");
}

static const char *ca_certificate =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIEADCCAuigAwIBAgIID+rOSdTGfGcwDQYJKoZIhvcNAQELBQAwgYsxCzAJBgNV\n"
    "BAYTAlVTMRkwFwYDVQQKExBDbG91ZEZsYXJlLCBJbmMuMTQwMgYDVQQLEytDbG91\n"
    "ZEZsYXJlIE9yaWdpbiBTU0wgQ2VydGlmaWNhdGUgQXV0aG9yaXR5MRYwFAYDVQQH\n"
    "Ew1TYW4gRnJhbmNpc2NvMRMwEQYDVQQIEwpDYWxpZm9ybmlhMB4XDTE5MDgyMzIx\n"
    "MDgwMFoXDTI5MDgxNTE3MDAwMFowgYsxCzAJBgNVBAYTAlVTMRkwFwYDVQQKExBD\n"
    "bG91ZEZsYXJlLCBJbmMuMTQwMgYDVQQLEytDbG91ZEZsYXJlIE9yaWdpbiBTU0wg\n"
    "Q2VydGlmaWNhdGUgQXV0aG9yaXR5MRYwFAYDVQQHEw1TYW4gRnJhbmNpc2NvMRMw\n"
    "EQYDVQQIEwpDYWxpZm9ybmlhMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC\n"
    "AQEAwEiVZ/UoQpHmFsHvk5isBxRehukP8DG9JhFev3WZtG76WoTthvLJFRKFCHXm\n"
    "V6Z5/66Z4S09mgsUuFwvJzMnE6Ej6yIsYNCb9r9QORa8BdhrkNn6kdTly3mdnykb\n"
    "OomnwbUfLlExVgNdlP0XoRoeMwbQ4598foiHblO2B/LKuNfJzAMfS7oZe34b+vLB\n"
    "yrP/1bgCSLdc1AxQc1AC0EsQQhgcyTJNgnG4va1c7ogPlwKyhbDyZ4e59N5lbYPJ\n"
    "SmXI/cAe3jXj1FBLJZkwnoDKe0v13xeF+nF32smSH0qB7aJX2tBMW4TWtFPmzs5I\n"
    "lwrFSySWAdwYdgxw180yKU0dvwIDAQABo2YwZDAOBgNVHQ8BAf8EBAMCAQYwEgYD\n"
    "VR0TAQH/BAgwBgEB/wIBAjAdBgNVHQ4EFgQUJOhTV118NECHqeuU27rhFnj8KaQw\n"
    "HwYDVR0jBBgwFoAUJOhTV118NECHqeuU27rhFnj8KaQwDQYJKoZIhvcNAQELBQAD\n"
    "ggEBAHwOf9Ur1l0Ar5vFE6PNrZWrDfQIMyEfdgSKofCdTckbqXNTiXdgbHs+TWoQ\n"
    "wAB0pfJDAHJDXOTCWRyTeXOseeOi5Btj5CnEuw3P0oXqdqevM1/+uWp0CM35zgZ8\n"
    "VD4aITxity0djzE6Qnx3Syzz+ZkoBgTnNum7d9A66/V636x4vTeqbZFBr9erJzgz\n"
    "hhurjcoacvRNhnjtDRM0dPeiCJ50CP3wEYuvUzDHUaowOsnLCjQIkWbR7Ni6KEIk\n"
    "MOz2U0OBSif3FTkhCgZWQKOOLo1P42jHC3ssUZAtVNXrCk3fw9/E15k8NPkBazZ6\n"
    "0iykLhH1trywrKRMVw67F44IE8Y=\n"
    "-----END CERTIFICATE-----\n";

static int provision_certificate(void)
{
    return modem_key_mgmt_write(TLS_SEC_TAG, MODEM_KEY_MGMT_CRED_TYPE_CA_CHAIN,
                               ca_certificate, strlen(ca_certificate));
}

#define TF02_FRAME_SIZE 9
#define TF02_HEADER 0x59
#define UART_BUFFER_SIZE 512

#define UART1_NODE DT_NODELABEL(uart1)
#define UART3_NODE DT_NODELABEL(uart3)

#define INA226_ADDR 0x40
#define INA226_REG_CONFIG        0x00
#define INA226_REG_SHUNT_VOLTAGE 0x01
#define INA226_REG_BUS_VOLTAGE   0x02
#define INA226_REG_POWER         0x03
#define INA226_REG_CURRENT       0x04
#define INA226_REG_CALIBRATION   0x05
#define I2C_DEV_NODE DT_NODELABEL(i2c2)

#define ENC3_A_PIN 15
#define ENC3_B_PIN 14
#define ENC2_A_PIN 17
#define ENC2_B_PIN 16
#define ENC1_A_PIN 19
#define ENC1_B_PIN 18
#define PULSES_PER_REV 2400
#define PULLEY_CIRCUMFERENCE_CM 30.590f

// Pretvorba enkoder impulsa u cm
static inline float encoder_count_to_cm(int32_t count);

// Enkoder pozicije (volatile jer ih mijenja ISR)
volatile int32_t encoder1_pos = 0;
volatile int32_t encoder2_pos = 0;
volatile int32_t encoder3_pos = 0;


static const struct device *uart1 = DEVICE_DT_GET(UART1_NODE);
static const struct device *uart3 = DEVICE_DT_GET(UART3_NODE);
static const struct device *i2c_dev;

static uint8_t uart1_rx_buf[UART_BUFFER_SIZE];
static uint8_t uart3_rx_buf[UART_BUFFER_SIZE];

static uint8_t rx_buffer1[TF02_FRAME_SIZE];
static uint8_t buffer_index1 = 0;
static uint8_t rx_buffer3[TF02_FRAME_SIZE];
static uint8_t buffer_index3 = 0;


static int ina226_write_register(uint8_t reg, uint16_t value);
static int ina226_read_register(uint8_t reg, uint16_t *value);

// Double-buffering za snapshotove
#define SNAPSHOT_BUFFER_SIZE 5
struct snapshot_sample {
    uint64_t timestamp;
    int16_t laser1;
    int16_t laser2;
    float voltage;
    float current;
    int32_t encoder1;
    int32_t encoder2;
    int32_t encoder3;
    float duty_cycle;
};
struct snapshot_sample snapshot_buffer_a[SNAPSHOT_BUFFER_SIZE];
struct snapshot_sample snapshot_buffer_b[SNAPSHOT_BUFFER_SIZE];
struct snapshot_sample *active_buffer = snapshot_buffer_a;
struct snapshot_sample *send_buffer = snapshot_buffer_b;
static uint8_t snapshot_idx = 0;
static bool send_ready = false;


// Bufferi za akumulaciju uzoraka lasera
#define MAX_LASER_SAMPLES_100MS 20
static uint16_t laser1_window[MAX_LASER_SAMPLES_100MS];
static uint8_t laser1_window_idx = 0;
static uint16_t laser2_window[MAX_LASER_SAMPLES_100MS];
static uint8_t laser2_window_idx = 0;

// Referentne vrijednosti lasera (postavljaju se pri inicijalizaciji)
static uint16_t laser1_reference = 0;
static uint16_t laser2_reference = 0;
static bool laser1_reference_set = false;
static bool laser2_reference_set = false;

// Buffer i varijable za dedicated voltage/current thread
#define VC_AVG_WINDOW 100
static float voltage_samples[VC_AVG_WINDOW];
static float current_samples[VC_AVG_WINDOW];
static volatile float latest_voltage_avg = 0.0f;
static volatile float latest_current_avg = 0.0f;
static struct k_mutex vc_avg_mutex;

// Dedicated thread za mjerenje napona i struje
#define VC_THREAD_STACK_SIZE 1024
#define VC_THREAD_PRIORITY 4
K_THREAD_STACK_DEFINE(vc_thread_stack, VC_THREAD_STACK_SIZE);
static struct k_thread vc_thread_data;

void voltage_current_thread(void *a, void *b, void *c) {
    int idx = 0;
    while (1) {
        float voltage = 0.0f, current = 0.0f;
        int ret_v = -1, ret_c = -1;
        if (i2c_dev) {
            uint16_t bus_voltage = 0;
            uint16_t current_raw = 0;
            ret_v = ina226_read_register(INA226_REG_BUS_VOLTAGE, &bus_voltage);
            if (ret_v == 0) {
                voltage = bus_voltage * 1.25f / 1000.0f;
            }
            ret_c = ina226_read_register(INA226_REG_CURRENT, &current_raw);
            if (ret_c == 0) {
                current = (float)((int16_t)current_raw) * 0.0005f;
            }
        }
        voltage_samples[idx] = voltage;
        current_samples[idx] = current;
        if (idx == 0) {
            printk("INA226: ret_v=%d, ret_c=%d, V=%.3f, I=%.3f\n", ret_v, ret_c, voltage, current);
        }
        idx++;
        // Kada god imaš barem 1 uzorak, računaj RMS
        if (idx >= VC_AVG_WINDOW) {
            float v_sum_sq = 0.0f, c_sum_sq = 0.0f;
            int valid_v = 0, valid_c = 0;
            for (int i = 0; i < idx; i++) {
                if (voltage_samples[i] != 0.0f) valid_v++;
                if (current_samples[i] != 0.0f) valid_c++;
                v_sum_sq += voltage_samples[i] * voltage_samples[i];
                c_sum_sq += current_samples[i] * current_samples[i];
            }
            float v_rms = (valid_v > 0) ? sqrtf(v_sum_sq / valid_v) : 0.0f;
            float c_rms = (valid_c > 0) ? sqrtf(c_sum_sq / valid_c) : 0.0f;
            printk("RMS: V=%.3f (%d valid), I=%.3f (%d valid)\n", v_rms, valid_v, c_rms, valid_c);
            k_mutex_lock(&vc_avg_mutex, K_FOREVER);
            latest_voltage_avg = v_rms;
            latest_current_avg = c_rms;
            k_mutex_unlock(&vc_avg_mutex);
            idx = 0;
        }
        k_msleep(1);
    }
}

static uint32_t laser1_total_frames = 0;
static uint32_t laser2_total_frames = 0;

static void process_frame(const char *label, uint8_t *rx_buffer)
{
    uint16_t distance = rx_buffer[2] | (rx_buffer[3] << 8);
    if (label[5] == '1') {
        // Postavi referentnu vrijednost za laser1 pri prvom frame-u
        if (!laser1_reference_set) {
            laser1_reference = distance;
            laser1_reference_set = true;
            printk("Laser1 referentna vrijednost postavljena na: %u\n", laser1_reference);
        }
        if (laser1_window_idx < MAX_LASER_SAMPLES_100MS)
            laser1_window[laser1_window_idx++] = distance;
        laser1_total_frames++;
    } else {
        // Postavi referentnu vrijednost za laser2 pri prvom frame-u
        if (!laser2_reference_set) {
            laser2_reference = distance;
            laser2_reference_set = true;
            printk("Laser2 referentna vrijednost postavljena na: %u\n", laser2_reference);
        }
        if (laser2_window_idx < MAX_LASER_SAMPLES_100MS)
            laser2_window[laser2_window_idx++] = distance;
        laser2_total_frames++;
    }
}

static void uart1_cb(const struct device *dev, struct uart_event *evt, void *user_data)
{
    if (evt->type == UART_RX_RDY) {
        const uint8_t *data = &evt->data.rx.buf[evt->data.rx.offset];
        size_t len = evt->data.rx.len;

        for (size_t i = 0; i < len; i++) {
            uint8_t byte = data[i];
            switch (buffer_index1) {
                case 0:
                    if (byte == TF02_HEADER)
                        rx_buffer1[buffer_index1++] = byte;
                    break;
                case 1:
                    if (byte == TF02_HEADER)
                        rx_buffer1[buffer_index1++] = byte;
                    else
                        buffer_index1 = 0;
                    break;
                default:
                    rx_buffer1[buffer_index1++] = byte;
                    if (buffer_index1 == TF02_FRAME_SIZE) {
                        process_frame("Laser1", rx_buffer1);
                        buffer_index1 = 0;
                    }
                    break;
            }
        }
    }
    if (evt->type == UART_RX_BUF_REQUEST) {
        uart_rx_buf_rsp(dev, uart1_rx_buf, sizeof(uart1_rx_buf));
    }
    if (evt->type == UART_RX_DISABLED) {
        uart_rx_enable(dev, uart1_rx_buf, sizeof(uart1_rx_buf), 50);
    }
}

static void uart3_cb(const struct device *dev, struct uart_event *evt, void *user_data)
{
    if (evt->type == UART_RX_RDY) {
        const uint8_t *data = &evt->data.rx.buf[evt->data.rx.offset];
        size_t len = evt->data.rx.len;

        for (size_t i = 0; i < len; i++) {
            uint8_t byte = data[i];
            switch (buffer_index3) {
                case 0:
                    if (byte == TF02_HEADER)
                        rx_buffer3[buffer_index3++] = byte;
                    break;
                case 1:
                    if (byte == TF02_HEADER)
                        rx_buffer3[buffer_index3++] = byte;
                    else
                        buffer_index3 = 0;
                    break;
                default:
                    rx_buffer3[buffer_index3++] = byte;
                    if (buffer_index3 == TF02_FRAME_SIZE) {
                        process_frame("Laser2", rx_buffer3);
                        buffer_index3 = 0;
                    }
                    break;
            }
        }
    }
    if (evt->type == UART_RX_BUF_REQUEST) {
        uart_rx_buf_rsp(dev, uart3_rx_buf, sizeof(uart3_rx_buf));
    }
    if (evt->type == UART_RX_DISABLED) {
        uart_rx_enable(dev, uart3_rx_buf, sizeof(uart3_rx_buf), 50);
    }
}

static int ina226_write_register(uint8_t reg, uint16_t value) {
    uint8_t data[3];
    data[0] = reg;
    data[1] = (value >> 8) & 0xFF;
    data[2] = value & 0xFF;
    return i2c_write(i2c_dev, data, 3, INA226_ADDR);
}

static int ina226_read_register(uint8_t reg, uint16_t *value) {
    uint8_t data[2];
    int ret;
    ret = i2c_write_read(i2c_dev, INA226_ADDR, &reg, 1, data, 2);
    if (ret < 0) {
        return ret;
    }
    *value = (data[0] << 8) | data[1];
    return 0;
}

void ina226_init(void)
{
    i2c_dev = DEVICE_DT_GET(I2C_DEV_NODE);
    if (!device_is_ready(i2c_dev)) {
        printk("I2C2 device not ready!\n");
        i2c_dev = NULL;
        return;
    }
    // INA226 config
    int ret = ina226_write_register(INA226_REG_CONFIG, 0x4127);
    if (ret < 0) {
        printk("INA226 config write fail\n");
        i2c_dev = NULL;
        return;
    }
    float current_lsb = 0.0005f;
    float rshunt = 0.002f;
    uint16_t calibration = (uint16_t)(0.00512f / (current_lsb * rshunt));
    ret = ina226_write_register(INA226_REG_CALIBRATION, calibration);
    if (ret < 0) {
        printk("INA226 calibration write fail\n");
        i2c_dev = NULL;
        return;
    }
    printk("INA226 initialized!\n");
}

void snapshot_thread(void)
{
    uint32_t period = 100; // ms
    uint32_t now = k_uptime_get();
    uint32_t next_time = ((now / period) + 1) * period;
    uint32_t snapshot_count = 0;
    uint32_t last_time = k_uptime_get();


    while (1) {
        // Koristi Unix vrijeme u milisekundama s NTP ako je dostupno
        uint64_t unix_time;
        if (ntp_time_synced && snapshot_unix_time_base > 0) {
            uint64_t uptime_now = k_uptime_get();
            unix_time = snapshot_unix_time_base + (uptime_now - snapshot_uptime_base);
        } else {
            unix_time = k_uptime_get(); // fallback
        }
        uint32_t t0 = k_uptime_get();
        last_time = t0;
        next_time += period;
        // 1. Pokupi prosjeke lasera
        uint16_t avg1 = 0, avg2 = 0;
        if (laser1_window_idx > 0) {
            uint32_t sum = 0;
            for (uint8_t i = 0; i < laser1_window_idx; i++) sum += laser1_window[i];
            avg1 = sum / laser1_window_idx;
        }
        if (laser2_window_idx > 0) {
            uint32_t sum = 0;
            for (uint8_t i = 0; i < laser2_window_idx; i++) sum += laser2_window[i];
            avg2 = sum / laser2_window_idx;
        }

        // Konvertiraj u razliku od referentne vrijednosti
        int16_t laser1_diff = (int16_t)avg1 - (int16_t)laser1_reference;
        int16_t laser2_diff = (int16_t)avg2 - (int16_t)laser2_reference;


        // 2. Uzmi zadnje izračunate prosjeke napona i struje iz dedicated threada
        float avg_voltage = 0.0f, avg_current = 0.0f;
        k_mutex_lock(&vc_avg_mutex, K_FOREVER);
        avg_voltage = latest_voltage_avg;
        avg_current = latest_current_avg;
        k_mutex_unlock(&vc_avg_mutex);

        snapshot_count++;
        laser1_window_idx = 0;
        laser2_window_idx = 0;

        // 3. Spremi snapshot s Unix vremenom u milisekundama
        active_buffer[snapshot_idx].timestamp = unix_time;
        active_buffer[snapshot_idx].laser1 = laser1_diff;
        active_buffer[snapshot_idx].laser2 = laser2_diff;
        active_buffer[snapshot_idx].voltage = avg_voltage;
        active_buffer[snapshot_idx].current = avg_current;
        active_buffer[snapshot_idx].encoder1 = encoder1_pos;
        active_buffer[snapshot_idx].encoder2 = encoder2_pos;
        active_buffer[snapshot_idx].encoder3 = encoder3_pos;
        active_buffer[snapshot_idx].duty_cycle = current_duty_step / 10.0f;
        snapshot_idx++;
        if (snapshot_idx == SNAPSHOT_BUFFER_SIZE) {
            struct snapshot_sample *tmp = active_buffer;
            active_buffer = send_buffer;
            send_buffer = tmp;
            snapshot_idx = 0;
            send_ready = true;
        }
        int32_t to_sleep = (int32_t)(next_time - k_uptime_get());
        if (to_sleep > 0) {
            k_msleep(to_sleep);
        }
    }
}
K_THREAD_STACK_DEFINE(snapshot_stack, 4096);
static struct k_thread snapshot_thread_data;

// Print thread stack and data
K_THREAD_STACK_DEFINE(print_stack, 4096);
static struct k_thread print_thread_data;

// Persistent HTTPS connection state
static int persistent_sock = -1;
static bool persistent_connected = false;

// Helper to open persistent TLS connection
static int open_persistent_connection(void) {
    if (persistent_connected && persistent_sock >= 0) {
        return 0; // Already connected
    }
    struct addrinfo *res;
    struct addrinfo hints = {
        .ai_family = AF_INET,
        .ai_socktype = SOCK_STREAM
    };
    int err = getaddrinfo(SERVER_HOST, NULL, &hints, &res);
    if (err) {
        LOG_ERR("DNS lookup fail: %d", err);
        return -1;
    }
    ((struct sockaddr_in *)res->ai_addr)->sin_port = htons(SERVER_PORT);
    int sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TLS_1_2);
    if (sock < 0) {
        LOG_ERR("socket() fail: %d", errno);
        freeaddrinfo(res);
        return -1;
    }
    err = setsockopt(sock, SOL_TLS, TLS_HOSTNAME, SERVER_HOST, strlen(SERVER_HOST));
    if (err) {
        LOG_ERR("setsockopt(TLS_HOSTNAME) fail: %d", errno);
        close(sock);
        freeaddrinfo(res);
        return -1;
    }
    nrf_sec_tag_t sec_tag_list[] = { TLS_SEC_TAG };
    err = setsockopt(sock, SOL_TLS, TLS_SEC_TAG_LIST, sec_tag_list, sizeof(sec_tag_list));
    if (err) {
        LOG_ERR("setsockopt(TLS_SEC_TAG_LIST) fail: %d", errno);
        close(sock);
        freeaddrinfo(res);
        return -1;
    }
    LOG_INF("Spajanje na server (persistent)...");
    err = connect(sock, res->ai_addr, sizeof(struct sockaddr_in));
    freeaddrinfo(res);
    if (err) {
        LOG_ERR("connect() fail: %d", errno);
        close(sock);
        return -1;
    }
    persistent_sock = sock;
    persistent_connected = true;
    return 0;
}

// Close persistent connection
static void close_persistent_connection(void) {
    if (persistent_sock >= 0) {
        close(persistent_sock);
        persistent_sock = -1;
        persistent_connected = false;
    }
}

// Funkcija za slanje JSON-a na server preko persistent konekcije
static int send_json_to_server(const char *json_buf, int json_len) {
    int err = open_persistent_connection();
    if (err) {
        LOG_ERR("Ne mogu otvoriti persistentnu konekciju");
        return -1;
    }
    int http_len = snprintf(http_buf, sizeof(http_buf),
        "POST %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %d\r\n"
        "Connection: keep-alive\r\n"
        "\r\n"
        "%s",
        SERVER_PATH, SERVER_HOST, json_len, json_buf);
    LOG_INF("Slanje HTTP POST na server (persistent)...");
    err = send(persistent_sock, http_buf, http_len, 0);
    if (err < 0) {
        LOG_ERR("send() fail: %d", errno);
        close_persistent_connection();
        return -1;
    }
    struct timeval timeout = {
        .tv_sec = 10,
        .tv_usec = 0
    };
    setsockopt(persistent_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    LOG_INF("Podaci poslani, cekanje na odgovor (recv)...");
    char recv_buf[512];
    err = recv(persistent_sock, recv_buf, sizeof(recv_buf) - 1, 0);
    LOG_INF("recv() returned: %d", err);
    if (err < 0) {
        LOG_ERR("recv() fail: %d (errno=%d)", err, errno);
        close_persistent_connection();
        return -1;
    } else if (err == 0) {
        LOG_ERR("recv() = 0: server closed connection without data");
        close_persistent_connection();
        return -1;
    } else {
        recv_buf[err] = '\0';
        LOG_INF("Primljen odgovor sa servera: %s", recv_buf);
        char hexbuf[4 * 32 + 1];
        int hexlen = (err > 32) ? 32 : err;
        for (int i = 0; i < hexlen; i++) {
            snprintf(&hexbuf[i * 3], 4, "%02X ", (unsigned char)recv_buf[i]);
        }
        hexbuf[hexlen * 3] = '\0';
        LOG_INF("Prvih %d bajtova (hex): %s", hexlen, hexbuf);
    }
    return 0;
}

// Helper to split 64-bit timestamp into high/low 32 bits (as integers)
static void split_u64_to_int(uint64_t value, uint32_t *high, uint32_t *low) {
    *high = (uint32_t)(value >> 32);
    *low = (uint32_t)(value & 0xFFFFFFFF);
}

void print_thread(void *a, void *b, void *c) {
    while (1) {
        if (send_ready) {
            // Koristi Unix vrijeme u milisekundama s NTP za dT_H i dT_L
            uint64_t dt;
            if (ntp_time_synced && snapshot_unix_time_base > 0) {
                uint64_t uptime_now = k_uptime_get();
                dt = snapshot_unix_time_base + (uptime_now - snapshot_uptime_base);
            } else {
                dt = k_uptime_get();
            }
            // Log full 64-bit dt value for debugging
            LOG_INF("print_thread: dt (ms) = %llu (0x%016llx)", dt, dt);
            uint32_t dt_h, dt_l;
            split_u64_to_int(dt, &dt_h, &dt_l);
            int len = 0;
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "{\n");
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "    \"iD\": { \n");
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "        \"sQ\": 23, \n");
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "        \"mA\": \"00:11:22:33:44:55\",\n");
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "        \"dT_H\": \"0x%08x\",\n", dt_h);
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "        \"dT_L\": \"0x%08x\",\n", dt_l);
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "        \"p\": \"A1\"\n");
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "    },\n");
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "    \"m\": [\n");
            for (int i = 0; i < SNAPSHOT_BUFFER_SIZE; i++) {
                uint64_t t = send_buffer[i].timestamp;
                uint32_t t_h, t_l;
                split_u64_to_int(t, &t_h, &t_l);
                float h1E_cm = encoder_count_to_cm(send_buffer[i].encoder1);
                float h2E_cm = encoder_count_to_cm(send_buffer[i].encoder2);
                float hRAZ_cm = encoder_count_to_cm(send_buffer[i].encoder3);
                len += snprintf(json_buf + len, sizeof(json_buf) - len,
                    "        {\n            \"h1L\": %d,\n            \"h1E\": %.3f,\n            \"h2L\": %d,\n            \"h2E\": %.3f,\n            \"hRAZ\": %.3f,\n            \"u\": %.3f,\n            \"i\": %.3f,\n            \"d\": %.1f,\n            \"t_H\": \"0x%08x\",\n            \"t_L\": \"0x%08x\"\n        }%s\n",
                    send_buffer[i].laser1,
                    h1E_cm,
                    send_buffer[i].laser2,
                    h2E_cm,
                    hRAZ_cm,
                    send_buffer[i].voltage,
                    send_buffer[i].current,
                    send_buffer[i].duty_cycle,
                    t_h, t_l,
                    (i < SNAPSHOT_BUFFER_SIZE - 1) ? "," : "");
            }
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "    ]\n");
            len += snprintf(json_buf + len, sizeof(json_buf) - len, "}\n");
            printf("\nJSON koji saljem:\n%s\n", json_buf);
            // Mjerenje vremena slanja paketa
            uint64_t t_start = k_uptime_get();
            send_json_to_server(json_buf, len);
            uint64_t t_end = k_uptime_get();
            LOG_INF("Vrijeme slanja paketa: %llu ms", (t_end - t_start));
            send_ready = false;
        }
        k_msleep(10);
    } 
}

// Pretvorba enkoder impulsa u cm
static inline float encoder_count_to_cm(int32_t count) {
    return ((float)count / (float)PULSES_PER_REV) * PULLEY_CIRCUMFERENCE_CM;
}

static void encoder1_isr(const struct device *dev, struct gpio_callback *cb, uint32_t pins) {
    static int last1_encoded = 0;
    int MSB = gpio_pin_get(dev, ENC1_A_PIN);
    int LSB = gpio_pin_get(dev, ENC1_B_PIN);
    int encoded = (MSB << 1) | LSB;
    int sum = (last1_encoded << 2) | encoded;
    if (sum == 0b1101 || sum == 0b0100 || sum == 0b0010 || sum == 0b1011) encoder1_pos++;
    else if (sum == 0b1110 || sum == 0b0111 || sum == 0b0001 || sum == 0b1000) encoder1_pos--;
    last1_encoded = encoded;
}
static void encoder2_isr(const struct device *dev, struct gpio_callback *cb, uint32_t pins) {
    static int last2_encoded = 0;
    int MSB = gpio_pin_get(dev, ENC2_A_PIN);
    int LSB = gpio_pin_get(dev, ENC2_B_PIN);
    int encoded = (MSB << 1) | LSB;
    int sum = (last2_encoded << 2) | encoded;
    if (sum == 0b1101 || sum == 0b0100 || sum == 0b0010 || sum == 0b1011) encoder2_pos++;
    else if (sum == 0b1110 || sum == 0b0111 || sum == 0b0001 || sum == 0b1000) encoder2_pos--;
    last2_encoded = encoded;
}
static void encoder3_isr(const struct device *dev, struct gpio_callback *cb, uint32_t pins) {
    static int last3_encoded = 0;
    int MSB = gpio_pin_get(dev, ENC3_A_PIN);
    int LSB = gpio_pin_get(dev, ENC3_B_PIN);
    int encoded = (MSB << 1) | LSB;
    int sum = (last3_encoded << 2) | encoded;
    if (sum == 0b1101 || sum == 0b0100 || sum == 0b0010 || sum == 0b1011) encoder3_pos++;
    else if (sum == 0b1110 || sum == 0b0111 || sum == 0b0001 || sum == 0b1000) encoder3_pos--;
    last3_encoded = encoded;
}

// Helper: Minimal NTP client for Zephyr 2.9.1 (IPv4, UDP, SNTP)
static int get_unix_time_from_ntp(uint64_t *unix_time_out) {
    const char *ntp_server = "hr.pool.ntp.org";
    const int ntp_port = 123;
    struct addrinfo hints = {
        .ai_family = AF_INET,
        .ai_socktype = SOCK_DGRAM
    };
    struct addrinfo *res = NULL;
    int err = getaddrinfo(ntp_server, NULL, &hints, &res);
    if (err || !res) {
        LOG_ERR("NTP DNS fail: %d", err);
        return -1;
    }
    ((struct sockaddr_in *)res->ai_addr)->sin_port = htons(ntp_port);
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        LOG_ERR("NTP socket() fail: %d", errno);
        freeaddrinfo(res);
        return -1;
    }
    // Build NTP request (48 bytes)
    uint8_t ntp_req[48] = {0};
    ntp_req[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)
    ssize_t sent = sendto(sock, ntp_req, sizeof(ntp_req), 0, res->ai_addr, sizeof(struct sockaddr_in));
    if (sent != 48) {
        LOG_ERR("NTP sendto() fail: %d", errno);
        close(sock);
        freeaddrinfo(res);
        return -1;
    }
    struct timeval timeout = {.tv_sec = 3, .tv_usec = 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    uint8_t ntp_resp[48] = {0};
    socklen_t addrlen = sizeof(struct sockaddr_in);
    ssize_t recvd = recvfrom(sock, ntp_resp, sizeof(ntp_resp), 0, res->ai_addr, &addrlen);
    close(sock);
    freeaddrinfo(res);
    if (recvd != 48) {
        LOG_ERR("NTP recvfrom() fail: %d", errno);
        return -1;
    }
    // Ispis sirovih 48 bajtova NTP odgovora
    char hexbuf[3*48+1];
    for (int i = 0; i < 48; i++) {
        snprintf(&hexbuf[i*3], 4, "%02X ", ntp_resp[i]);
    }
    hexbuf[3*48] = '\0';
    LOG_INF("NTP RAW: %s", hexbuf);
    // NTP time is in bytes 40-43 (big-endian, seconds since 1900)
    uint32_t ntp_secs = (ntp_resp[40] << 24) | (ntp_resp[41] << 16) | (ntp_resp[42] << 8) | ntp_resp[43];
    // Fractional part (bytes 44-47)
    uint32_t ntp_frac = (ntp_resp[44] << 24) | (ntp_resp[45] << 16) | (ntp_resp[46] << 8) | ntp_resp[47];
    // Convert to Unix epoch (since 1970)
    const uint32_t NTP_UNIX_OFFSET = 2208988800UL;
    if (ntp_secs < NTP_UNIX_OFFSET) {
        LOG_ERR("NTP time invalid");
        return -1;
    }
    // Izračun Unix vremena u milisekundama
    uint64_t unix_ms = ((uint64_t)(ntp_secs - NTP_UNIX_OFFSET)) * 1000ULL + ((uint64_t)ntp_frac * 1000ULL) / 0x100000000ULL;
    LOG_INF("NTP Unix vrijeme: %llu ms", unix_ms);
    *unix_time_out = unix_ms;
    return 0;
}

void main(void)
{
    int err;
    LOG_INF("Inicijalizacija modema...");
    err = nrf_modem_lib_init();
    if (err) {
        LOG_ERR("Neuspjela inicijalizacija modema: %d", err);
        return;
    }
    LOG_INF("Provisioning certifikata...");
    err = provision_certificate();
    if (err) {
        LOG_ERR("Neuspješno upisivanje certifikata: %d", err);
        return;
    }
    LOG_INF("Povezivanje na LTE mrežu...");
    err = lte_lc_connect();
    if (err) {
        LOG_ERR("Neuspjelo povezivanje na LTE: %d", err);
        return;
    }
    LOG_INF("Povezan na mrežu...");
    // Dohvati Unix vrijeme s NTP servera i postavi bazu (retry do 30 sekundi)
    int time_retry = 0;
    const int time_retry_max = 15; // 15x2s = 30s
    do {
        uint64_t ntp_time = 0;
        err = get_unix_time_from_ntp(&ntp_time);
        if (err == 0 && ntp_time > 1000000000ULL) {
            snapshot_unix_time_base = ntp_time;
            ntp_time_synced = true;
            break;
        }
        k_sleep(K_SECONDS(2));
        time_retry++;
        LOG_INF("Čekam sinkronizaciju vremena s NTP servera... pokušaj %d", time_retry);
    } while (time_retry < time_retry_max);
    snapshot_uptime_base = k_uptime_get();
    if (snapshot_unix_time_base > 1000000000ULL) {
        uint32_t t_h, t_l;
        split_u64_to_int(snapshot_unix_time_base, &t_h, &t_l);
        LOG_INF("Unix vrijeme s NTP: 0x%08x%08x", t_h, t_l);
    } else {
        LOG_WRN("Nije moguće dohvatiti Unix vrijeme s NTP servera ni nakon čekanja! Koristit će se uptime.");
    }

    // TCP connect test
    test_tcp_connect();
    // TLS handshake test (tvoj server, s CA certifikatom)
    test_tls_handshake();

    if (!device_is_ready(uart1)) {
        printf("UART1 device not ready!\n");
        return;
    }
    if (!device_is_ready(uart3)) {
        printf("UART3 device not ready!\n");
        return;
    }
    uart_callback_set(uart1, uart1_cb, NULL);
    uart_rx_enable(uart1, uart1_rx_buf, sizeof(uart1_rx_buf), 50);
    uart_callback_set(uart3, uart3_cb, NULL);
    uart_rx_enable(uart3, uart3_rx_buf, sizeof(uart3_rx_buf), 50);
    printf("TF02-Pro UART async parser started (Laser1=uart1, Laser2=uart3)\n");
    ina226_init();

    // GPIO init za enkodere
    const struct device *gpio_dev = device_get_binding("GPIO_0");
    if (!gpio_dev) {
        printk("GPIO device not found\n");
        return;
    }
    gpio_pin_configure(gpio_dev, ENC1_A_PIN, GPIO_INPUT | GPIO_PULL_UP);
    gpio_pin_configure(gpio_dev, ENC1_B_PIN, GPIO_INPUT | GPIO_PULL_UP);
    gpio_pin_configure(gpio_dev, ENC2_A_PIN, GPIO_INPUT | GPIO_PULL_UP);
    gpio_pin_configure(gpio_dev, ENC2_B_PIN, GPIO_INPUT | GPIO_PULL_UP);
    gpio_pin_configure(gpio_dev, ENC3_A_PIN, GPIO_INPUT | GPIO_PULL_UP);
    gpio_pin_configure(gpio_dev, ENC3_B_PIN, GPIO_INPUT | GPIO_PULL_UP);
    gpio_pin_interrupt_configure(gpio_dev, ENC1_A_PIN, GPIO_INT_EDGE_BOTH);
    gpio_pin_interrupt_configure(gpio_dev, ENC1_B_PIN, GPIO_INT_EDGE_BOTH);
    gpio_pin_interrupt_configure(gpio_dev, ENC2_A_PIN, GPIO_INT_EDGE_BOTH);
    gpio_pin_interrupt_configure(gpio_dev, ENC2_B_PIN, GPIO_INT_EDGE_BOTH);
    gpio_pin_interrupt_configure(gpio_dev, ENC3_A_PIN, GPIO_INT_EDGE_BOTH);
    gpio_pin_interrupt_configure(gpio_dev, ENC3_B_PIN, GPIO_INT_EDGE_BOTH);
    static struct gpio_callback gpio_cb1, gpio_cb2, gpio_cb3;
    gpio_init_callback(&gpio_cb1, encoder1_isr, BIT(ENC1_A_PIN) | BIT(ENC1_B_PIN));
    gpio_add_callback(gpio_dev, &gpio_cb1);
    gpio_init_callback(&gpio_cb2, encoder2_isr, BIT(ENC2_A_PIN) | BIT(ENC2_B_PIN));
    gpio_add_callback(gpio_dev, &gpio_cb2);
    gpio_init_callback(&gpio_cb3, encoder3_isr, BIT(ENC3_A_PIN) | BIT(ENC3_B_PIN));
    gpio_add_callback(gpio_dev, &gpio_cb3);


    k_thread_create(&snapshot_thread_data, snapshot_stack, K_THREAD_STACK_SIZEOF(snapshot_stack),
        (k_thread_entry_t)snapshot_thread, NULL, NULL, NULL, 5, 0, K_NO_WAIT);
    k_thread_create(&print_thread_data, print_stack, K_THREAD_STACK_SIZEOF(print_stack),
        (k_thread_entry_t)print_thread, NULL, NULL, NULL, 7, 0, K_NO_WAIT);
    // Start PWM demo thread (runs independently)
    k_thread_create(&pwm_thread_data, pwm_thread_stack, K_THREAD_STACK_SIZEOF(pwm_thread_stack),
        pwm_demo_thread, NULL, NULL, NULL, PWM_THREAD_PRIORITY, 0, K_NO_WAIT);

    // Inicijalizacija mutexa za voltage/current prosjeke
    k_mutex_init(&vc_avg_mutex);
    // Start dedicated thread za mjerenje napona i struje
    k_thread_create(&vc_thread_data, vc_thread_stack, K_THREAD_STACK_SIZEOF(vc_thread_stack),
        voltage_current_thread, NULL, NULL, NULL, VC_THREAD_PRIORITY, 0, K_NO_WAIT);
}
