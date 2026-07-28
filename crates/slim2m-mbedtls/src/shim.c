#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/timing.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#define SLIM2M_PSK_SUITE 0xC0A8
#define SLIM2M_CERT_SUITE 0xC0AE
#define SLIM2M_INVALID_ARGUMENT (-0x7F00)
#define SLIM2M_ALLOCATION_FAILED (-0x7F01)
#define SLIM2M_TRANSPORT_FAILED (-0x7F02)

typedef struct slim2m_dtls_client {
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config config;
    mbedtls_timing_delay_context timer;
    mbedtls_x509_crt ca;
    mbedtls_x509_crt chain;
    mbedtls_pk_context key;
    mbedtls_ssl_session saved_session;
    int saved_session_valid;
    int suites[2];
} slim2m_dtls_client;

static void slim2m_client_free_fields(slim2m_dtls_client *client)
{
    if (client == NULL) {
        return;
    }
    mbedtls_ssl_free(&client->ssl);
    mbedtls_ssl_config_free(&client->config);
    mbedtls_x509_crt_free(&client->ca);
    mbedtls_x509_crt_free(&client->chain);
    mbedtls_pk_free(&client->key);
    mbedtls_ssl_session_free(&client->saved_session);
    mbedtls_net_free(&client->net);
}

void slim2m_dtls_client_free(slim2m_dtls_client *client)
{
    slim2m_client_free_fields(client);
    free(client);
}

static slim2m_dtls_client *slim2m_client_new(void)
{
    slim2m_dtls_client *client = calloc(1, sizeof(*client));
    if (client == NULL) {
        return NULL;
    }
    mbedtls_net_init(&client->net);
    mbedtls_ssl_init(&client->ssl);
    mbedtls_ssl_config_init(&client->config);
    mbedtls_x509_crt_init(&client->ca);
    mbedtls_x509_crt_init(&client->chain);
    mbedtls_pk_init(&client->key);
    mbedtls_ssl_session_init(&client->saved_session);
    return client;
}

static int slim2m_configure_common(
    slim2m_dtls_client *client,
    uint32_t read_timeout_ms,
    const unsigned char *own_cid,
    size_t own_cid_len)
{
    int result = mbedtls_ssl_config_defaults(
        &client->config,
        MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_DATAGRAM,
        MBEDTLS_SSL_PRESET_DEFAULT);
    if (result != 0) {
        return result;
    }

    mbedtls_ssl_conf_min_tls_version(
        &client->config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(
        &client->config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_read_timeout(&client->config, read_timeout_ms);
    mbedtls_ssl_conf_handshake_timeout(&client->config, 500, 4000);

    if (own_cid_len > 0) {
        result = mbedtls_ssl_conf_cid(
            &client->config, own_cid_len, MBEDTLS_SSL_UNEXPECTED_CID_FAIL);
        if (result != 0) {
            return result;
        }
    }

    result = mbedtls_ssl_setup(&client->ssl, &client->config);
    if (result != 0) {
        return result;
    }
    if (own_cid_len > 0) {
        result = mbedtls_ssl_set_cid(
            &client->ssl, MBEDTLS_SSL_CID_ENABLED, own_cid, own_cid_len);
        if (result != 0) {
            return result;
        }
    }
    mbedtls_ssl_set_timer_cb(
        &client->ssl,
        &client->timer,
        mbedtls_timing_set_delay,
        mbedtls_timing_get_delay);
    return 0;
}

static int slim2m_load_blob(
    unsigned char **copy,
    size_t *copy_len,
    const unsigned char *source,
    size_t source_len)
{
    if (source == NULL || source_len == 0 || source_len == SIZE_MAX) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    *copy = malloc(source_len + 1);
    if (*copy == NULL) {
        return SLIM2M_ALLOCATION_FAILED;
    }
    memcpy(*copy, source, source_len);
    (*copy)[source_len] = 0;
    *copy_len = source_len;
    if (source_len >= 10 &&
        memcmp(source, "-----BEGIN", sizeof("-----BEGIN") - 1) == 0) {
        *copy_len += 1;
    }
    return 0;
}

static int slim2m_handshake(slim2m_dtls_client *client)
{
    struct mbedtls_timing_hr_time handshake_timer;
    int result;
    (void) mbedtls_timing_get_timer(&handshake_timer, 1);
    do {
        result = mbedtls_ssl_handshake(&client->ssl);
        if (mbedtls_timing_get_timer(&handshake_timer, 0) >= 10000) {
            return MBEDTLS_ERR_SSL_TIMEOUT;
        }
    } while (result == MBEDTLS_ERR_SSL_WANT_READ ||
             result == MBEDTLS_ERR_SSL_WANT_WRITE ||
             result == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED);
    if (result == 0) {
        mbedtls_ssl_session_free(&client->saved_session);
        mbedtls_ssl_session_init(&client->saved_session);
        client->saved_session_valid = 0;
    }
    return result;
}

static int slim2m_connect(
    slim2m_dtls_client *client,
    const char *host,
    const char *port,
    const unsigned char *saved_session,
    size_t saved_session_len)
{
    int result = mbedtls_net_connect(
        &client->net, host, port, MBEDTLS_NET_PROTO_UDP);
    if (result != 0) {
        return SLIM2M_TRANSPORT_FAILED;
    }
    mbedtls_ssl_set_bio(
        &client->ssl,
        &client->net,
        mbedtls_net_send,
        mbedtls_net_recv,
        mbedtls_net_recv_timeout);

    if (saved_session_len > 0) {
        mbedtls_ssl_session session;
        mbedtls_ssl_session_init(&session);
        result = mbedtls_ssl_session_load(
            &session, saved_session, saved_session_len);
        if (result == 0) {
            result = mbedtls_ssl_set_session(&client->ssl, &session);
        }
        mbedtls_ssl_session_free(&session);
        if (result != 0) {
            return result;
        }
    }
    return slim2m_handshake(client);
}

int slim2m_dtls_connect_psk(
    slim2m_dtls_client **output,
    const char *host,
    const char *port,
    const unsigned char *identity,
    size_t identity_len,
    const unsigned char *key,
    size_t key_len,
    uint32_t read_timeout_ms,
    const unsigned char *own_cid,
    size_t own_cid_len,
    const unsigned char *saved_session,
    size_t saved_session_len)
{
    if (output == NULL || host == NULL || port == NULL ||
        identity == NULL || identity_len == 0 ||
        key == NULL || key_len == 0 ||
        own_cid_len > MBEDTLS_SSL_CID_IN_LEN_MAX ||
        (own_cid_len > 0 && own_cid == NULL) ||
        (saved_session_len > 0 && saved_session == NULL)) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    *output = NULL;
    if (psa_crypto_init() != PSA_SUCCESS) {
        return SLIM2M_ALLOCATION_FAILED;
    }

    slim2m_dtls_client *client = slim2m_client_new();
    if (client == NULL) {
        return SLIM2M_ALLOCATION_FAILED;
    }
    client->suites[0] = SLIM2M_PSK_SUITE;

    int result = slim2m_configure_common(
        client, read_timeout_ms, own_cid, own_cid_len);
    if (result == 0) {
        mbedtls_ssl_conf_ciphersuites(&client->config, client->suites);
        result = mbedtls_ssl_conf_psk(
            &client->config, key, key_len, identity, identity_len);
    }
    if (result == 0) {
        result = slim2m_connect(
            client, host, port, saved_session, saved_session_len);
    }
    if (result != 0) {
        slim2m_dtls_client_free(client);
        return result;
    }
    *output = client;
    return 0;
}

int slim2m_dtls_connect_x509(
    slim2m_dtls_client **output,
    const char *host,
    const char *port,
    const char *server_name,
    const unsigned char *client_chain,
    size_t client_chain_len,
    const unsigned char *private_key,
    size_t private_key_len,
    const unsigned char *trusted_ca,
    size_t trusted_ca_len,
    uint32_t read_timeout_ms,
    const unsigned char *own_cid,
    size_t own_cid_len,
    const unsigned char *saved_session,
    size_t saved_session_len)
{
    if (output == NULL || host == NULL || port == NULL ||
        server_name == NULL || client_chain == NULL ||
        private_key == NULL || trusted_ca == NULL) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    *output = NULL;
    if (psa_crypto_init() != PSA_SUCCESS) {
        return SLIM2M_ALLOCATION_FAILED;
    }

    slim2m_dtls_client *client = slim2m_client_new();
    if (client == NULL) {
        return SLIM2M_ALLOCATION_FAILED;
    }

    unsigned char *chain_copy = NULL;
    unsigned char *key_copy = NULL;
    unsigned char *ca_copy = NULL;
    size_t chain_parse_len = 0;
    size_t key_parse_len = 0;
    size_t ca_parse_len = 0;
    int result = slim2m_load_blob(
        &chain_copy, &chain_parse_len, client_chain, client_chain_len);
    if (result == 0) {
        result = slim2m_load_blob(
            &key_copy, &key_parse_len, private_key, private_key_len);
    }
    if (result == 0) {
        result = slim2m_load_blob(
            &ca_copy, &ca_parse_len, trusted_ca, trusted_ca_len);
    }
    if (result == 0) {
        result = mbedtls_x509_crt_parse(
            &client->chain, chain_copy, chain_parse_len);
    }
    if (result == 0) {
        result = mbedtls_pk_parse_key(
            &client->key, key_copy, key_parse_len, NULL, 0);
    }
    if (result == 0) {
        result = mbedtls_x509_crt_parse(
            &client->ca, ca_copy, ca_parse_len);
    }
    free(chain_copy);
    free(key_copy);
    free(ca_copy);

    client->suites[0] = SLIM2M_CERT_SUITE;
    if (result == 0) {
        result = slim2m_configure_common(
            client, read_timeout_ms, own_cid, own_cid_len);
    }
    if (result == 0) {
        static const uint16_t groups[] = {
            MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
            MBEDTLS_SSL_IANA_TLS_GROUP_NONE
        };
        mbedtls_ssl_conf_ciphersuites(&client->config, client->suites);
        mbedtls_ssl_conf_groups(&client->config, groups);
        mbedtls_ssl_conf_authmode(
            &client->config, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&client->config, &client->ca, NULL);
        result = mbedtls_ssl_conf_own_cert(
            &client->config, &client->chain, &client->key);
    }
    if (result == 0) {
        result = mbedtls_ssl_set_hostname(&client->ssl, server_name);
    }
    if (result == 0) {
        result = slim2m_connect(
            client, host, port, saved_session, saved_session_len);
    }
    if (result != 0) {
        slim2m_dtls_client_free(client);
        return result;
    }
    *output = client;
    return 0;
}

int slim2m_dtls_read(
    slim2m_dtls_client *client, unsigned char *buffer, size_t capacity)
{
    if (client == NULL || (capacity > 0 && buffer == NULL) ||
        capacity > INT_MAX) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    return mbedtls_ssl_read(&client->ssl, buffer, capacity);
}

int slim2m_dtls_write(
    slim2m_dtls_client *client, const unsigned char *data, size_t length)
{
    if (client == NULL || (length > 0 && data == NULL) || length > INT_MAX) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    return mbedtls_ssl_write(&client->ssl, data, length);
}

void slim2m_dtls_set_read_timeout(
    slim2m_dtls_client *client, uint32_t timeout_ms)
{
    if (client != NULL) {
        mbedtls_ssl_conf_read_timeout(&client->config, timeout_ms);
    }
}

int slim2m_dtls_ciphersuite(const slim2m_dtls_client *client)
{
    if (client == NULL) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    return mbedtls_ssl_get_ciphersuite_id_from_ssl(&client->ssl);
}

int slim2m_dtls_peer_cid(
    slim2m_dtls_client *client,
    int *enabled,
    unsigned char *buffer,
    size_t *length)
{
    if (client == NULL || enabled == NULL || length == NULL ||
        (*length > 0 && buffer == NULL) ||
        *length < MBEDTLS_SSL_CID_OUT_LEN_MAX) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    size_t actual = 0;
    int result = mbedtls_ssl_get_peer_cid(
        &client->ssl, enabled, buffer, &actual);
    *length = actual;
    return result;
}

int slim2m_dtls_rebind(
    slim2m_dtls_client *client, const char *host, const char *port)
{
    if (client == NULL || host == NULL || port == NULL) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    mbedtls_net_free(&client->net);
    mbedtls_net_init(&client->net);
    int result = mbedtls_net_connect(
        &client->net, host, port, MBEDTLS_NET_PROTO_UDP);
    if (result == 0) {
        mbedtls_ssl_set_bio(
            &client->ssl,
            &client->net,
            mbedtls_net_send,
            mbedtls_net_recv,
            mbedtls_net_recv_timeout);
    }
    return result == 0 ? 0 : SLIM2M_TRANSPORT_FAILED;
}

int slim2m_dtls_save_session(
    slim2m_dtls_client *client,
    unsigned char *buffer,
    size_t capacity,
    size_t *length)
{
    if (client == NULL || length == NULL ||
        (capacity > 0 && buffer == NULL)) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    int result = 0;
    if (!client->saved_session_valid) {
        result = mbedtls_ssl_get_session(
            &client->ssl, &client->saved_session);
        if (result == 0) {
            client->saved_session_valid = 1;
        }
    }
    if (result != 0) {
        return result;
    }
    return mbedtls_ssl_session_save(
        &client->saved_session, buffer, capacity, length);
}

int slim2m_dtls_close_notify(slim2m_dtls_client *client)
{
    if (client == NULL) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    return mbedtls_ssl_close_notify(&client->ssl);
}

int slim2m_dtls_renew(slim2m_dtls_client *client)
{
    if (client == NULL) {
        return SLIM2M_INVALID_ARGUMENT;
    }
    int result = mbedtls_ssl_session_reset(&client->ssl);
    if (result != 0) {
        return result;
    }
    mbedtls_ssl_set_bio(
        &client->ssl,
        &client->net,
        mbedtls_net_send,
        mbedtls_net_recv,
        mbedtls_net_recv_timeout);
    mbedtls_ssl_set_timer_cb(
        &client->ssl,
        &client->timer,
        mbedtls_timing_set_delay,
        mbedtls_timing_get_delay);
    return slim2m_handshake(client);
}

int slim2m_dtls_error_want_read(void)
{
    return MBEDTLS_ERR_SSL_WANT_READ;
}

int slim2m_dtls_error_timeout(void)
{
    return MBEDTLS_ERR_SSL_TIMEOUT;
}

int slim2m_dtls_error_peer_closed(void)
{
    return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
}

int slim2m_dtls_error_transport(void)
{
    return SLIM2M_TRANSPORT_FAILED;
}
