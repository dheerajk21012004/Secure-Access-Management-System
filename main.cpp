#include "mbed.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdint>

#include "mbedtls/md.h"

// ===================== Hardware =====================
DigitalOut door_led(LED1);      // Door actuator (LED)
DigitalIn  button(BUTTON1);     // Your test showed pressed becomes 1 (active-high)

// ===================== FSM =====================
enum class State { LOCKED, PENDING, UNLOCKED, DENIED };
static State state = State::LOCKED;

static uint32_t current_nonce = 0;
static uint32_t pending_deadline = 0;
static uint32_t unlock_deadline  = 0;

static const uint32_t PENDING_TIMEOUT_MS = 90000; // 90s
static const uint32_t MAX_TTL_MS         = 10000; // 10s hard max (enforced on NUCLEO)
static const int      DOOR_ID            = 1;

// ===================== HMAC Key =====================
// For coursework demo: shared secret between Host and NUCLEO.
// (In real systems you'd use per-device keys and secure storage.)
static const unsigned char HMAC_KEY[] = "SAM_DEMO_SHARED_KEY_2026";
static const size_t HMAC_KEY_LEN = sizeof(HMAC_KEY) - 1;

// ===================== Nonce generator =====================
static uint32_t make_nonce() {
    static uint32_t x = 0xA5A5A5A5u;
    x ^= (uint32_t)us_ticker_read();
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return x;
}

// ===================== Serial line input =====================
// Reads a line from stdin (Keil terminal) without blocking.
// Returns true only when a full line '\n' is received.
static bool read_line(char *buf, size_t buf_sz) {
    static char line[200];
    static size_t len = 0;

    while (true) {
        int c = getchar();
        if (c == EOF) return false;  // no character available
        if (c == '\r') continue;

        if (c == '\n') {
            line[len] = '\0';
            strncpy(buf, line, buf_sz - 1);
            buf[buf_sz - 1] = '\0';
            len = 0;
            return true;
        }

        if (len + 1 < sizeof(line)) {
            line[len++] = (char)c;
        } else {
            // overflow -> reset
            len = 0;
        }
    }
}

// ===================== Protocol output =====================
static void send_req(uint32_t nonce) {
    printf("REQ;door=%d;nonce=%lu;reason=doorbell\r\n", DOOR_ID, (unsigned long)nonce);
}

static void send_ack(const char *status) {
    printf("ACK;status=%s\r\n", status);
}

// ===================== Parse DEC command =====================
// Expected format:
// DEC;nonce=123;action=GRANT;ttl=5;sig=<64hex>
static bool parse_dec(const char *line,
                      uint32_t *nonce,
                      char *action,
                      uint32_t *ttl_sec,
                      const char **sig_hex)
{
    if (strncmp(line, "DEC;", 4) != 0) return false;

    const char *p_nonce  = strstr(line, "nonce=");
    const char *p_action = strstr(line, "action=");
    const char *p_ttl    = strstr(line, "ttl=");
    const char *p_sig    = strstr(line, "sig=");

    if (!p_nonce || !p_action || !p_ttl || !p_sig) return false;

    *nonce = (uint32_t)strtoul(p_nonce + 6, nullptr, 10);

    if (strncmp(p_action + 7, "GRANT", 5) == 0) *action = 'G';
    else if (strncmp(p_action + 7, "REFUSE", 6) == 0) *action = 'R';
    else return false;

    *ttl_sec = (uint32_t)strtoul(p_ttl + 4, nullptr, 10);

    *sig_hex = p_sig + 4; // points at first hex char
    return true;
}

// ===================== HMAC helpers =====================
static bool hex_encode(const unsigned char *in, size_t in_len, char *out, size_t out_sz) {
    static const char *HEX = "0123456789abcdef";
    if (out_sz < (in_len * 2 + 1)) return false;

    for (size_t i = 0; i < in_len; i++) {
        out[i*2]   = HEX[(in[i] >> 4) & 0x0F];
        out[i*2+1] = HEX[in[i] & 0x0F];
    }
    out[in_len * 2] = '\0';
    return true;
}

// Message to sign: "nonce|action|ttl|door"
static bool verify_hmac(uint32_t nonce, char action, uint32_t ttl_sec, int door, const char *sig_hex) {
    char msg[80];
    snprintf(msg, sizeof(msg), "%lu|%c|%lu|%d",
             (unsigned long)nonce, action, (unsigned long)ttl_sec, door);

    unsigned char mac[32]; // SHA256 output
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;

    int rc = mbedtls_md_hmac(md,
                            HMAC_KEY, HMAC_KEY_LEN,
                            (const unsigned char*)msg, strlen(msg),
                            mac);
    if (rc != 0) return false;

    char mac_hex[65];
    if (!hex_encode(mac, sizeof(mac), mac_hex, sizeof(mac_hex))) return false;

    // Compare first 64 hex chars
    return (strncmp(sig_hex, mac_hex, 64) == 0);
}

// ===================== Main =====================
int main() {
    setbuf(stdout, NULL);
    printf("BOOT: SAM Controller Phase-2 (HMAC enabled)\r\n");
    printf("Expect DEC with: sig=<64hex>\r\n");

    door_led = 0;

    // Debounce
    uint32_t last_change = 0;
    int last_b = button.read();

    while (true) {
        uint32_t now = Kernel::get_ms_count();

        // --- button debounce (pressed when BTN==1) ---
        int b = button.read();
        if (b != last_b) {
            last_b = b;
            last_change = now;
        }
        bool pressed_stable = (b == 1) && (now - last_change > 40);

        // --- FSM ---
        if (state == State::LOCKED) {
            door_led = 0;

            if (pressed_stable) {
                current_nonce = make_nonce();
                send_req(current_nonce);
                pending_deadline = now + PENDING_TIMEOUT_MS;
                state = State::PENDING;

                // prevent retrigger while held
                ThisThread::sleep_for(200ms);
            }
        }
        else if (state == State::PENDING) {
            // timeout
            if ((int32_t)(now - pending_deadline) >= 0) {
                send_ack("TIMEOUT");
                state = State::DENIED;
            }

            // incoming decision
            char line[200];
            if (read_line(line, sizeof(line))) {
                uint32_t n = 0, ttl_sec = 0;
                char act = 0;
                const char *sig = nullptr;

                if (!parse_dec(line, &n, &act, &ttl_sec, &sig)) {
                    send_ack("BAD_FORMAT");
                }
                else if (n != current_nonce) {
                    send_ack("BAD_NONCE");
                }
                else if (ttl_sec == 0 || ttl_sec * 1000 > MAX_TTL_MS) {
                    send_ack("BAD_TTL");
                }
                else if (!verify_hmac(n, act, ttl_sec, DOOR_ID, sig)) {
                    send_ack("BAD_SIG");
                }
                else {
                    // Valid decision
                    if (act == 'G') {
                        unlock_deadline = now + ttl_sec * 1000;
                        door_led = 1;
                        send_ack("OK");
                        state = State::UNLOCKED;
                    } else {
                        send_ack("DENIED");
                        state = State::DENIED;
                    }
                }
            }
        }
        else if (state == State::UNLOCKED) {
            // Blink LED every 250 ms while unlocked
            if (((now / 250) % 2) == 0) {
                door_led = 1;
            } 
            else {
                door_led = 0;
            }

            if ((int32_t)(now - unlock_deadline) >= 0) {
                door_led = 0;
                state = State::LOCKED;
            }
        }
        else if (state == State::DENIED) {
            // blink once for deny
            door_led = 1;
            ThisThread::sleep_for(120ms);
            door_led = 0;
            ThisThread::sleep_for(120ms);
            state = State::LOCKED;
        }

        ThisThread::sleep_for(10ms);
    }
}
