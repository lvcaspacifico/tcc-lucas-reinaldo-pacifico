#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "pico/stdlib.h"
#include "pico/time.h"
#include "hardware/timer.h"
#include "pico/cyw43_arch.h"
#include "lwip/apps/mqtt.h"
#include "mbedtls/aes.h"
#include "mbedtls/gcm.h"
#include "mbedtls/chacha20.h"
#include "mbedtls/poly1305.h"
#include "mbedtls/chachapoly.h"

#define WIFI_SSID        "Pacificozappen"
#define WIFI_PASSWORD    "1058923727"
#define MQTT_BROKER      "192.168.3.227"
#define MQTT_BROKER_PORT 1883
#define MQTT_TOPIC       "pico/cripto"
#define REPETICOES       30

static const int TAMANHOS[]  = {64, 128, 256, 1024};
#define NUM_TAMANHOS 4

static mqtt_client_t *mqtt_client;
static volatile bool  mqtt_conectado = false;

static void mqtt_connection_cb(mqtt_client_t *client, void *arg, mqtt_connection_status_t status) {
    (void)client;
    (void)arg;
    mqtt_conectado = (status == MQTT_CONNECT_ACCEPTED);
    printf("MQTT status: %d\n", status);
}

static void mqtt_pub_cb(void *arg, err_t result) {
    (void)arg;
    (void)result;
}

static void mqtt_publish_msg(const char *msg) {
    cyw43_arch_lwip_begin();
    err_t result = mqtt_publish(mqtt_client, MQTT_TOPIC, msg, strlen(msg), 0, 0, mqtt_pub_cb, NULL);
    cyw43_arch_lwip_end();
    if (result != ERR_OK) {
        printf("ERRO: falha ao publicar MQTT, codigo %d\n", result);
    }
    sleep_ms(50);
}

static uint8_t KEY_16[16];
static uint8_t KEY_32[32];
static uint8_t IV_12[12];

static uint8_t s_output[1024 + 16];
static uint8_t s_tag[16];

static uint32_t medir_aes128_gcm(const uint8_t *payload, size_t len) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, KEY_16, 128);

    uint32_t t0 = time_us_32();
    mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT,
                               len, IV_12, 12,
                               NULL, 0,
                               payload, s_output,
                               16, s_tag);
    uint32_t t1 = time_us_32();

    mbedtls_gcm_free(&ctx);
    return t1 - t0;
}

static uint32_t medir_aes256_gcm(const uint8_t *payload, size_t len) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, KEY_32, 256);

    uint32_t t0 = time_us_32();
    mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT,
                               len, IV_12, 12,
                               NULL, 0,
                               payload, s_output,
                               16, s_tag);
    uint32_t t1 = time_us_32();

    mbedtls_gcm_free(&ctx);
    return t1 - t0;
}

static uint32_t medir_chacha20_poly1305(const uint8_t *payload, size_t len) {
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    mbedtls_chachapoly_setkey(&ctx, KEY_32);

    uint32_t t0 = time_us_32();
    mbedtls_chachapoly_encrypt_and_tag(&ctx,
                                        len, IV_12,
                                        NULL, 0,
                                        payload, s_output,
                                        s_tag);
    uint32_t t1 = time_us_32();

    mbedtls_chachapoly_free(&ctx);
    return t1 - t0;
}

int main() {
    stdio_init_all();
    sleep_ms(2000);

    printf("Iniciando experimento...\n");

    for (int i = 0; i < 16; i++) KEY_16[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 32; i++) KEY_32[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 12; i++) IV_12[i]  = (uint8_t)(i + 10);

    if (cyw43_arch_init_with_country(CYW43_COUNTRY_BRAZIL)) {
        printf("ERRO: falha ao inicializar Wi-Fi\n");
        return 1;
    }
    cyw43_arch_enable_sta_mode();
    printf("Conectando ao Wi-Fi...\n");
    int wifi_result = cyw43_arch_wifi_connect_timeout_ms(WIFI_SSID, WIFI_PASSWORD,
                                                          CYW43_AUTH_WPA2_MIXED_PSK, 30000);
    if (wifi_result) {
        printf("ERRO: falha ao conectar Wi-Fi, codigo %d\n", wifi_result);
        return 1;
    }
    printf("Wi-Fi OK!\n");

    ip_addr_t broker_ip;
    if (!ipaddr_aton(MQTT_BROKER, &broker_ip)) {
        printf("ERRO: IP do broker MQTT invalido\n");
        return 1;
    }

    printf("Criando cliente MQTT...\n");
    cyw43_arch_lwip_begin();
    mqtt_client = mqtt_client_new();
    cyw43_arch_lwip_end();
    if (!mqtt_client) {
        printf("ERRO: falha ao criar cliente MQTT\n");
        return 1;
    }

    struct mqtt_connect_client_info_t ci;
    memset(&ci, 0, sizeof(ci));
    ci.client_id  = "pico2w_c";
    ci.keep_alive = 60;

    printf("Conectando ao MQTT...\n");
    cyw43_arch_lwip_begin();
    err_t mqtt_result = mqtt_client_connect(mqtt_client, &broker_ip, MQTT_BROKER_PORT,
                                             mqtt_connection_cb, NULL, &ci);
    cyw43_arch_lwip_end();
    if (mqtt_result != ERR_OK) {
        printf("ERRO: falha ao iniciar conexao MQTT, codigo %d\n", mqtt_result);
        return 1;
    }

    for (int i = 0; i < 100 && !mqtt_conectado; i++) {
        cyw43_arch_poll();
        sleep_ms(100);
    }

    if (!mqtt_conectado) {
        printf("ERRO: timeout ao conectar MQTT\n");
        return 1;
    }
    printf("MQTT OK! Iniciando medicoes...\n");

    mqtt_publish_msg("algoritmo,payload_bytes,repeticao,tempo_us");

    static uint8_t payload[1024];
    for (int i = 0; i < 1024; i++) payload[i] = (uint8_t)(i & 0xFF);

    char msg[128];

    for (int t = 0; t < NUM_TAMANHOS; t++) {
        int tam = TAMANHOS[t];
        for (int rep = 1; rep <= REPETICOES; rep++) {
            uint32_t tempo;

            tempo = medir_aes128_gcm(payload, (size_t)tam);
            snprintf(msg, sizeof(msg), "AES-128-GCM,%d,%d,%lu", tam, rep, (unsigned long)tempo);
            mqtt_publish_msg(msg);

            tempo = medir_aes256_gcm(payload, (size_t)tam);
            snprintf(msg, sizeof(msg), "AES-256-GCM,%d,%d,%lu", tam, rep, (unsigned long)tempo);
            mqtt_publish_msg(msg);

            tempo = medir_chacha20_poly1305(payload, (size_t)tam);
            snprintf(msg, sizeof(msg), "ChaCha20-Poly1305,%d,%d,%lu", tam, rep, (unsigned long)tempo);
            mqtt_publish_msg(msg);
        }
    }

    mqtt_publish_msg("FIM");
    printf("Experimento concluido!\n");

    cyw43_arch_deinit();
    return 0;
}
