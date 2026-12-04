/*
 * Copyright (c) 2026 the picotls contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */
#include <stdlib.h>
#include <string.h>
#include "curve25519.h"
#include "picotls.h"
#include "picotls/minicrypto.h"

/* mlkem-native is built as part of this compilation unit using only the portable C code; the namespace covers the symbols that cannot
 * be made static */
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX ptls_minicrypto_mlkem768
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_CUSTOM_ZEROIZE
static inline void mlk_zeroize(void *p, size_t len)
{
    ptls_clear_memory(p, len);
}
#include "mlkem_native.c"
/* the .c file #undefs the API at the end; bring that back */
#include "mlkem_native.h"

#define X25519_KEY_SIZE 32
#define CLIENT_SHARE_SIZE (MLKEM768_PUBLICKEYBYTES + X25519_KEY_SIZE)
#define SERVER_SHARE_SIZE (MLKEM768_CIPHERTEXTBYTES + X25519_KEY_SIZE)
#define SECRET_SIZE (MLKEM768_BYTES + X25519_KEY_SIZE)

struct st_x25519mlkem768_context_t {
    ptls_key_exchange_context_t super;
    uint8_t pubkey[CLIENT_SHARE_SIZE];
    struct {
        uint8_t mlkem[MLKEM768_SECRETKEYBYTES];
        uint8_t x25519[X25519_KEY_SIZE];
    } privkey;
};

static void x25519_keypair(uint8_t *pub, uint8_t *priv)
{
    ptls_minicrypto_random_bytes(priv, X25519_KEY_SIZE);
    cf_curve25519_mul_base(pub, priv);
}

static int x25519_derive(uint8_t *secret, const uint8_t *priv, const uint8_t *peer)
{
    static const uint8_t zeros[X25519_KEY_SIZE] = {0};

    cf_curve25519_mul(secret, priv, peer);
    return ptls_mem_equal(secret, zeros, sizeof(zeros)) ? PTLS_ALERT_ILLEGAL_PARAMETER : 0;
}

static void free_secret(ptls_iovec_t *secret)
{
    if (secret->base != NULL) {
        ptls_clear_memory(secret->base, secret->len);
        free(secret->base);
    }
    *secret = ptls_iovec_init(NULL, 0);
}

static int x25519mlkem768_on_exchange(ptls_key_exchange_context_t **_ctx, int release, ptls_iovec_t *secret,
                                      ptls_iovec_t ciphertext)
{
    struct st_x25519mlkem768_context_t *ctx = (void *)*_ctx;
    int ret;

    if (secret == NULL) {
        ret = 0;
        goto Exit;
    }

    *secret = ptls_iovec_init(NULL, 0);

    if (ciphertext.len != SERVER_SHARE_SIZE) {
        ret = PTLS_ALERT_ILLEGAL_PARAMETER;
        goto Exit;
    }

    if ((secret->base = malloc(SECRET_SIZE)) == NULL) {
        ret = PTLS_ERROR_NO_MEMORY;
        goto Exit;
    }
    secret->len = SECRET_SIZE;

    if (ptls_minicrypto_mlkem768_dec(secret->base, ciphertext.base, ctx->privkey.mlkem) != 0) {
        ret = PTLS_ERROR_LIBRARY;
        goto Exit;
    }
    ret = x25519_derive(secret->base + MLKEM768_BYTES, ctx->privkey.x25519, ciphertext.base + MLKEM768_CIPHERTEXTBYTES);

Exit:
    if (secret != NULL && ret != 0)
        free_secret(secret);
    if (release) {
        ptls_clear_memory(&ctx->privkey, sizeof(ctx->privkey));
        free(ctx);
        *_ctx = NULL;
    }
    return ret;
}

static int x25519mlkem768_create(ptls_key_exchange_algorithm_t *algo, ptls_key_exchange_context_t **_ctx)
{
    struct st_x25519mlkem768_context_t *ctx;
    uint8_t coins[2 * MLKEM768_SYMBYTES];
    int ret;

    if ((ctx = malloc(sizeof(*ctx))) == NULL)
        return PTLS_ERROR_NO_MEMORY;
    ctx->super = (ptls_key_exchange_context_t){algo, ptls_iovec_init(ctx->pubkey, sizeof(ctx->pubkey)), x25519mlkem768_on_exchange};

    ptls_minicrypto_random_bytes(coins, sizeof(coins));
    ret = ptls_minicrypto_mlkem768_keypair_derand(ctx->pubkey, ctx->privkey.mlkem, coins);
    ptls_clear_memory(coins, sizeof(coins));
    if (ret != 0) {
        free(ctx);
        return PTLS_ERROR_LIBRARY;
    }
    x25519_keypair(ctx->pubkey + MLKEM768_PUBLICKEYBYTES, ctx->privkey.x25519);

    *_ctx = &ctx->super;
    return 0;
}

static int x25519mlkem768_exchange(ptls_key_exchange_algorithm_t *algo, ptls_iovec_t *ciphertext, ptls_iovec_t *secret,
                                   ptls_iovec_t peerkey)
{
    uint8_t coins[MLKEM768_SYMBYTES], x25519_priv[X25519_KEY_SIZE];
    int ret;

    *ciphertext = ptls_iovec_init(NULL, 0);
    *secret = ptls_iovec_init(NULL, 0);

    if (peerkey.len != CLIENT_SHARE_SIZE) {
        ret = PTLS_ALERT_ILLEGAL_PARAMETER;
        goto Exit;
    }

    if ((ciphertext->base = malloc(SERVER_SHARE_SIZE)) == NULL) {
        ret = PTLS_ERROR_NO_MEMORY;
        goto Exit;
    }
    ciphertext->len = SERVER_SHARE_SIZE;
    if ((secret->base = malloc(SECRET_SIZE)) == NULL) {
        ret = PTLS_ERROR_NO_MEMORY;
        goto Exit;
    }
    secret->len = SECRET_SIZE;

    /* can only fail due to the FIPS 203 encapsulation key check, as no allocator or RNG is hooked into mlkem-native */
    ptls_minicrypto_random_bytes(coins, sizeof(coins));
    if (ptls_minicrypto_mlkem768_enc_derand(ciphertext->base, secret->base, peerkey.base, coins) != 0) {
        ret = PTLS_ALERT_ILLEGAL_PARAMETER;
        goto Exit;
    }
    x25519_keypair(ciphertext->base + MLKEM768_CIPHERTEXTBYTES, x25519_priv);
    ret = x25519_derive(secret->base + MLKEM768_BYTES, x25519_priv, peerkey.base + MLKEM768_PUBLICKEYBYTES);

Exit:
    if (ret != 0) {
        free(ciphertext->base);
        *ciphertext = ptls_iovec_init(NULL, 0);
        free_secret(secret);
    }
    ptls_clear_memory(coins, sizeof(coins));
    ptls_clear_memory(x25519_priv, sizeof(x25519_priv));
    return ret;
}

ptls_key_exchange_algorithm_t ptls_minicrypto_x25519mlkem768 = {.id = PTLS_GROUP_X25519MLKEM768,
                                                                .name = PTLS_GROUP_NAME_X25519MLKEM768,
                                                                .create = x25519mlkem768_create,
                                                                .exchange = x25519mlkem768_exchange,
                                                                .post_quantum = 1};
