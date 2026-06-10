#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "pico/stdlib.h"
#include "pico/time.h"
#include "hardware/timer.h"
#include "pico/cyw43_arch.h"
#include "lwip/apps/mqtt.h"
#include "lwip/tcp.h"
#include "lwip/memp.h"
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

#define LOG(fmt, ...) do { printf("[LOG] " fmt "\n", ##__VA_ARGS__); sleep_ms(100); } while(0)

static const int TAMANHOS[] = {64, 128, 256, 1024};
#define NUM_TAMANHOS 4

static mqtt_client_t        *mqtt_client;
static volatile bool         mqtt_conectado = false;
static volatile int          mqtt_last_status = -1;

static void mqtt_connection_cb(mqtt_client_t *client, void *arg, mqtt_connection_status_t status) {
    (void)client;
    (void)arg;
    mqtt_last_status  = (int)status;
    mqtt_conectado    = (status == MQTT_CONNECT_ACCEPTED);
    printf("[CB] mqtt_connection_cb chamado, status=%d (%s)\n",
           status,
           status == MQTT_CONNECT_ACCEPTED      ? "ACEITO" :
           status == MQTT_CONNECT_REFUSED_PROTOCOL_VERSION ? "RECUSADO: versao" :
           status == MQTT_CONNECT_REFUSED_IDENTIFIER      ? "RECUSADO: id" :
           status == MQTT_CONNECT_REFUSED_SERVER          ? "RECUSADO: servidor" :
           status == MQTT_CONNECT_REFUSED_USERNAME_PASS   ? "RECUSADO: usuario/senha" :
           status == MQTT_CONNECT_DISCONNECTED            ? "DESCONECTADO" :
           status == MQTT_CONNECT_TIMEOUT                 ? "TIMEOUT" : "DESCONHECIDO");
    sleep_ms(100);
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
        LOG("ERRO mqtt_publish: %d", result);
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
    int r = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, KEY_16, 128);
    if (r != 0) { LOG("aes128 setkey erro: %d", r); }

    uint32_t t0 = time_us_32();
    r = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT,
                                   len, IV_12, 12, NULL, 0,
                                   payload, s_output, 16, s_tag);
    uint32_t t1 = time_us_32();
    if (r != 0) { LOG("aes128 crypt erro: %d", r); }

    mbedtls_gcm_free(&ctx);
    return t1 - t0;
}

static uint32_t medir_aes256_gcm(const uint8_t *payload, size_t len) {
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int r = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, KEY_32, 256);
    if (r != 0) { LOG("aes256 setkey erro: %d", r); }

    uint32_t t0 = time_us_32();
    r = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT,
                                   len, IV_12, 12, NULL, 0,
                                   payload, s_output, 16, s_tag);
    uint32_t t1 = time_us_32();
    if (r != 0) { LOG("aes256 crypt erro: %d", r); }

    mbedtls_gcm_free(&ctx);
    return t1 - t0;
}

static uint32_t medir_chacha20_poly1305(const uint8_t *payload, size_t len) {
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int r = mbedtls_chachapoly_setkey(&ctx, KEY_32);
    if (r != 0) { LOG("chachapoly setkey erro: %d", r); }

    uint32_t t0 = time_us_32();
    r = mbedtls_chachapoly_encrypt_and_tag(&ctx, len, IV_12,
                                            NULL, 0,
                                            payload, s_output, s_tag);
    uint32_t t1 = time_us_32();
    if (r != 0) { LOG("chachapoly crypt erro: %d", r); }

    mbedtls_chachapoly_free(&ctx);
    return t1 - t0;
}

int main() {
    stdio_init_all();
    sleep_ms(3000);

    LOG("=== BOOT ===");
    LOG("stdio_init_all OK");

    for (int i = 0; i < 16; i++) KEY_16[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 32; i++) KEY_32[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 12; i++) IV_12[i]  = (uint8_t)(i + 10);
    LOG("Chaves e IVs inicializados");

    LOG("Chamando cyw43_arch_init_with_country...");
    int r = cyw43_arch_init_with_country(CYW43_COUNTRY_BRAZIL);
    LOG("cyw43_arch_init_with_country retornou: %d", r);
    if (r) {
        LOG("ERRO FATAL: falha ao inicializar Wi-Fi");
        return 1;
    }

    LOG("Chamando cyw43_arch_enable_sta_mode...");
    cyw43_arch_enable_sta_mode();
    LOG("STA mode habilitado");

    LOG("Chamando cyw43_arch_wifi_connect_timeout_ms (timeout=30s)...");
    int wifi_r = cyw43_arch_wifi_connect_timeout_ms(WIFI_SSID, WIFI_PASSWORD,
                                                     CYW43_AUTH_WPA2_MIXED_PSK, 30000);
    LOG("wifi_connect retornou: %d", wifi_r);
    if (wifi_r) {
        LOG("ERRO FATAL: nao conectou ao Wi-Fi, codigo=%d", wifi_r);
        return 1;
    }

    extern struct netif *netif_default;
    LOG("========== REDE ==========" );
    LOG("  Pico IP  : %s", ip4addr_ntoa(netif_ip4_addr(netif_default)));
    LOG("  Gateway  : %s", ip4addr_ntoa(netif_ip4_gw(netif_default)));
    LOG("  Netmask  : %s", ip4addr_ntoa(netif_ip4_netmask(netif_default)));
    LOG("  Broker   : %s:%d", MQTT_BROKER, MQTT_BROKER_PORT);

    const ip4_addr_t *pico_ip  = netif_ip4_addr(netif_default);
    const ip4_addr_t *pico_gw  = netif_ip4_gw(netif_default);
    const ip4_addr_t *pico_nm  = netif_ip4_netmask(netif_default);

    if (ip4_addr_isany_val(*pico_ip)) {
        LOG("AVISO: Pico ainda sem IP (DHCP nao concluiu?)");
    }

    ip_addr_t broker_ip;
    int ip_ok = ipaddr_aton(MQTT_BROKER, &broker_ip);
    if (!ip_ok) {
        LOG("ERRO FATAL: IP do broker invalido");
        return 1;
    }

    ip4_addr_t broker4;
    ip4_addr_copy(broker4, *ip_2_ip4(&broker_ip));
    bool mesmo_subnet = ip4_addr_netcmp(&broker4, pico_ip, pico_nm);
    LOG("  Broker na mesma subnet que o Pico? %s", mesmo_subnet ? "SIM" : "NAO");
    if (!mesmo_subnet) {
        LOG("  -> Gateway sera usado: %s", ip4addr_ntoa(pico_gw));
        if (ip4_addr_isany_val(*pico_gw)) {
            LOG("  AVISO: gateway e 0.0.0.0, broker pode ser inalcancavel!");
        }
    }
    LOG("==========================");

    LOG("Chamando cyw43_arch_lwip_begin (pre mqtt_client_new)...");
    cyw43_arch_lwip_begin();
    LOG("lwip_begin OK, chamando mqtt_client_new...");
    mqtt_client = mqtt_client_new();
    LOG("mqtt_client_new retornou: %p", mqtt_client);
    cyw43_arch_lwip_end();
    LOG("lwip_end OK");

    if (!mqtt_client) {
        LOG("ERRO FATAL: mqtt_client_new retornou NULL");
        return 1;
    }
    LOG("Cliente MQTT criado com sucesso");

    struct mqtt_connect_client_info_t ci;
    memset(&ci, 0, sizeof(ci));
    ci.client_id  = "pico2w_c";
    ci.keep_alive = 60;

    LOG("========== MQTT CONNECT ==========");
    LOG("  client_id : %s", ci.client_id);
    LOG("  keep_alive: %d", ci.keep_alive);
    LOG("  broker IP : %s", ipaddr_ntoa(&broker_ip));
    LOG("  broker port: %d", MQTT_BROKER_PORT);

    cyw43_arch_lwip_begin();
    err_t mqtt_r = mqtt_client_connect(mqtt_client, &broker_ip, MQTT_BROKER_PORT,
                                        mqtt_connection_cb, NULL, &ci);
    LOG("  mqtt_client_connect() retornou: %d (%s)",
        (int)mqtt_r, mqtt_r == ERR_OK ? "ERR_OK - TCP SYN enviado" :
                     mqtt_r == ERR_RTE ? "ERR_RTE - sem rota para broker" :
                     mqtt_r == ERR_MEM ? "ERR_MEM - sem memoria" :
                     mqtt_r == ERR_VAL ? "ERR_VAL - argumento invalido" : "OUTRO ERRO");
    cyw43_arch_lwip_end();
    LOG("==================================");

    if (mqtt_r != ERR_OK) {
        LOG("ERRO FATAL: mqtt_client_connect falhou, codigo=%d", (int)mqtt_r);
        return 1;
    }

    LOG("Aguardando TCP+MQTT handshake (ate 120s)...");
    for (int i = 0; i < 1200 && !mqtt_conectado; i++) {
        if (i % 10 == 0) {
            LOG("  [%3ds] mqtt_conectado=%d | ultimo_cb_status=%d | tcp_conectado=%d",
                i / 10, (int)mqtt_conectado, mqtt_last_status, (int)mqtt_client_is_connected(mqtt_client));
        }
        sleep_ms(100);
    }

    LOG("Loop de espera encerrado. mqtt_conectado=%d, ultimo_status=%d",
        (int)mqtt_conectado, mqtt_last_status);

    if (!mqtt_conectado) {
        LOG("ERRO FATAL: timeout ou falha ao conectar MQTT, status=%d", mqtt_last_status);
        return 1;
    }
    LOG("MQTT conectado com sucesso!");

    LOG("Publicando cabecalho CSV...");
    mqtt_publish_msg("algoritmo,payload_bytes,repeticao,tempo_us");
    LOG("Cabecalho publicado");

    static uint8_t payload[1024];
    for (int i = 0; i < 1024; i++) payload[i] = (uint8_t)(i & 0xFF);
    LOG("Payload inicializado");

    char msg[128];

    for (int t = 0; t < NUM_TAMANHOS; t++) {
        int tam = TAMANHOS[t];
        LOG("--- Iniciando tamanho %d bytes ---", tam);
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
        LOG("--- Tamanho %d bytes concluido ---", tam);
    }

    mqtt_publish_msg("FIM");
    LOG("Experimento concluido!");

    cyw43_arch_deinit();
    return 0;
}
