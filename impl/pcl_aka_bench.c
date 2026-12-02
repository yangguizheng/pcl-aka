/*
 * PCL-AKA reference implementation and cross-curve benchmark (OpenSSL 3.0+)
 * Compile: gcc -O2 -Wall -Wextra -o pcl_aka_bench impl/pcl_aka_bench.c -lcrypto -lm
 * Run pinned to CPU 0: taskset -c 0 env OMP_NUM_THREADS=1 ./pcl_aka_bench
 *
 * Protocol operations corresponding to Algorithms 1 and 2 of the manuscript:
 *   - Real SM2/P-256 curve parameters (a, b, G, P_pub) inside Z = H1(ID || a || b || G || P_pub)
 *   - Partial-key verification t*G + X == W + lambda*P_pub during enrollment
 *   - Non-zero scalar sampling & rejection in Z_n^* (excludes 0)
 *   - Software code-offset FE.Gen and FE.Rep with simulated PUF responses and BER noise
 *   - Exact wire serialization & deserialization of M1, M2, M3 (cached & online modes)
 *   - Timestamp window checks, EC point validation, constant-time CRYPTO_memcmp tag verification
 *   - Full-transcript binding tr = <ID_D, ID_G, [W_D, W_G], E_D, E_G, TS_D, TS_G>
 *   - Exact domain labels: "sk", "mask", "eph", "sess", "conf", "tagGW", "tagDev"
 *   - Explicit secret zeroization via BN_clear_free() & OPENSSL_cleanse() on all exit paths
 *   - 6 negative security tests (cross-GW relay, stale TS, invalid point, bad tagG/tagD, bad W_D)
 *   - Endpoint B measurement: SM4-GCM / AES-128-GCM 128-byte first protected data delivery
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

static int cmp_dbl(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef struct { double median, mean, p95; } Stats;

static Stats summarize(double *arr, int n) {
    double sum = 0.0;
    for (int i = 0; i < n; i++) sum += arr[i];
    qsort(arr, n, sizeof(double), cmp_dbl);
    Stats s = { arr[n / 2], sum / (double)n, arr[(int)(n * 0.95)] };
    return s;
}

static void read_cpu_model(char *out, size_t outsz) {
    snprintf(out, outsz, "unknown-cpu");
    FILE *f = fopen("/proc/cpuinfo", "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "model name", 10) == 0) {
            char *p = strchr(line, ':');
            if (p) {
                p++;
                while (*p == ' ' || *p == '\t') p++;
                size_t len = strlen(p);
                while (len > 0 && (p[len-1] == '\n' || p[len-1] == '\r')) p[--len] = '\0';
                snprintf(out, outsz, "%s", p);
                break;
            }
        }
    }
    fclose(f);
}

static void put_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24) & 0xff);
    dst[1] = (uint8_t)((v >> 16) & 0xff);
    dst[2] = (uint8_t)((v >>  8) & 0xff);
    dst[3] = (uint8_t)(v & 0xff);
}

static uint32_t get_be32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] <<  8) |  (uint32_t)src[3];
}

static void hash_fn(const EVP_MD *md, const uint8_t *in, size_t len, uint8_t out[32]) {
    unsigned int olen = 32;
    EVP_Digest(in, len, out, &olen, md, NULL);
}

static void hash_labeled(const EVP_MD *md, const char *label, const uint8_t *in, size_t len, uint8_t out[32]) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    unsigned int olen = 32;
    EVP_DigestInit_ex(mctx, md, NULL);
    EVP_DigestUpdate(mctx, label, strlen(label));
    EVP_DigestUpdate(mctx, in, len);
    EVP_DigestFinal_ex(mctx, out, &olen);
    EVP_MD_CTX_free(mctx);
}

static void hmac_labeled(const EVP_MD *md, const uint8_t key[32], const char *label,
                         const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    size_t llen = strlen(label);
    uint8_t *buf = malloc(llen + mlen);
    memcpy(buf, label, llen);
    memcpy(buf + llen, msg, mlen);
    unsigned int olen = 32;
    HMAC(md, key, 32, buf, llen + mlen, out, &olen);
    OPENSSL_cleanse(buf, llen + mlen);
    free(buf);
}

/* Sample uniform non-zero scalar in Z_n^* (strictly rejects 0) */
static void bn_rand_nonzero(BIGNUM *r, const BIGNUM *order) {
    do {
        BN_rand_range(r, order);
    } while (BN_is_zero(r));
}

/* Map 32-byte digest into Z_n^* (rejects 0 via domain counter if hash mod n == 0) */
static void hash_to_scalar_nonzero(const EVP_MD *md, const char *label,
                                   const uint8_t *in, size_t len,
                                   const BIGNUM *order, BN_CTX *ctx, BIGNUM *out_bn) {
    uint8_t h[32];
    hash_labeled(md, label, in, len, h);
    BN_bin2bn(h, 32, out_bn);
    BN_mod(out_bn, out_bn, order, ctx);
    uint8_t ctr = 1;
    while (BN_is_zero(out_bn)) {
        uint8_t re[33];
        memcpy(re, h, 32); re[32] = ctr++;
        hash_labeled(md, label, re, 33, h);
        BN_bin2bn(h, 32, out_bn);
        BN_mod(out_bn, out_bn, order, ctx);
        OPENSSL_cleanse(re, sizeof(re));
    }
    OPENSSL_cleanse(h, sizeof(h));
}

/* Code-offset Fuzzy Extractor (3x repetition majority code over 256 bits + hash) */
static void fe_gen_sim(const EVP_MD *md, const uint8_t puf_ref[96],
                       uint8_t seed_out[32], uint8_t helper_out[96]) {
    uint8_t msg[32];
    RAND_bytes(msg, 32);
    for (int i = 0; i < 32; i++) {
        helper_out[i]      = puf_ref[i]      ^ msg[i];
        helper_out[32 + i] = puf_ref[32 + i] ^ msg[i];
        helper_out[64 + i] = puf_ref[64 + i] ^ msg[i];
    }
    hash_fn(md, msg, 32, seed_out);
    OPENSSL_cleanse(msg, sizeof(msg));
}

static void fe_rep_sim(const EVP_MD *md, const uint8_t puf_noisy[96],
                       const uint8_t helper[96], uint8_t seed_out[32]) {
    uint8_t dec[32];
    for (int i = 0; i < 32; i++) {
        uint8_t a = puf_noisy[i]      ^ helper[i];
        uint8_t b = puf_noisy[32 + i] ^ helper[32 + i];
        uint8_t c = puf_noisy[64 + i] ^ helper[64 + i];
        dec[i] = (a & b) | (b & c) | (a & c);
    }
    hash_fn(md, dec, 32, seed_out);
    OPENSSL_cleanse(dec, sizeof(dec));
}

/* Inject independent bit flips at probability ber into src[96] -> dst[96] */
static void inject_ber_noise(const uint8_t src[96], uint8_t dst[96], double ber) {
    memcpy(dst, src, 96);
    if (ber <= 0.0) return;
    uint32_t thresh = (uint32_t)(ber * 4294967295.0);
    uint32_t rbuf[96 * 8];
    RAND_bytes((uint8_t *)rbuf, sizeof(rbuf));
    for (int i = 0; i < 96; i++) {
        uint8_t mask = 0;
        for (int b = 0; b < 8; b++) {
            if (rbuf[i * 8 + b] < thresh) mask |= (uint8_t)(1u << b);
        }
        dst[i] ^= mask;
    }
}

/* Inject guaranteed-correctable 1-bit-per-triple noise (for deterministic handshake testing) */
static void inject_correctable_noise(const uint8_t src[96], uint8_t dst[96], int n_flips) {
    memcpy(dst, src, 96);
    uint8_t idx[64];
    RAND_bytes(idx, sizeof(idx));
    for (int k = 0; k < n_flips && k < 32; k++) {
        int byte_i = k;
        int copy_i = idx[2 * k] % 3;
        int bit_i  = idx[2 * k + 1] & 7;
        dst[copy_i * 32 + byte_i] ^= (uint8_t)(1u << bit_i);
    }
}

static int point_encode(const EC_GROUP *grp, const EC_POINT *pt, uint8_t out[33], BN_CTX *ctx) {
    return EC_POINT_point2oct(grp, pt, POINT_CONVERSION_COMPRESSED, out, 33, ctx) == 33;
}

static int point_decode_validate(const EC_GROUP *grp, const uint8_t in[33], EC_POINT *pt, BN_CTX *ctx) {
    if (!EC_POINT_oct2point(grp, pt, in, 33, ctx)) return 0;
    if (EC_POINT_is_at_infinity(grp, pt)) return 0;
    if (EC_POINT_is_on_curve(grp, pt, ctx) != 1) return 0;
    return 1;
}

/* Compute Z_i = H1(ID_i || a || b || G || P_pub) per Algorithm 1 */
static void compute_Z(const EC_GROUP *grp, const EVP_MD *md, const EC_POINT *Ppub,
                      const uint8_t id[16], BN_CTX *ctx, uint8_t Z_out[32]) {
    BIGNUM *p = BN_new(), *a = BN_new(), *b = BN_new();
    EC_GROUP_get_curve(grp, p, a, b, ctx);
    uint8_t buf[16 + 32 + 32 + 33 + 33];
    memcpy(buf, id, 16);
    BN_bn2binpad(a, buf + 16, 32);
    BN_bn2binpad(b, buf + 48, 32);
    point_encode(grp, EC_GROUP_get0_generator(grp), buf + 80, ctx);
    point_encode(grp, Ppub, buf + 113, ctx);
    hash_labeled(md, "H1", buf, sizeof(buf), Z_out);
    BN_free(p); BN_free(a); BN_free(b);
}

static void compute_lambda(const EVP_MD *md, const uint8_t W_bytes[33], const uint8_t Z[32],
                           const BIGNUM *order, BN_CTX *ctx, BIGNUM *lam_out) {
    uint8_t in[33 + 32];
    memcpy(in, W_bytes, 33);
    memcpy(in + 33, Z, 32);
    hash_to_scalar_nonzero(md, "H2", in, sizeof(in), order, ctx, lam_out);
}

/* Device NVM structure: public data and masked partial key. */
typedef struct {
    uint8_t id[16];
    uint8_t c_D[16];
    uint8_t P_D[96];
    uint8_t W_D[33];
    uint8_t ct_D[32];
    uint8_t PK_G_cached[33];
} DeviceNVM;

/* Gateway state */
typedef struct {
    uint8_t id[16];
    uint8_t W_G[33];
    BIGNUM *sk_G;
    uint8_t PK_D_cached[33];
    uint8_t expected_dev_id[16];
} GatewayState;

/* SM4-GCM, or AES-128-GCM fallback, for a 128-byte packet (Endpoint B) */
static int aead_encrypt(const EVP_CIPHER *cipher, const uint8_t key[16], const uint8_t iv[12],
                        const uint8_t *pt, int ptlen, uint8_t *ct, uint8_t tag[16]) {
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    int len = 0, ok = 1;
    ok &= EVP_EncryptInit_ex(cctx, cipher, NULL, NULL, NULL);
    ok &= EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    ok &= EVP_EncryptInit_ex(cctx, NULL, NULL, key, iv);
    ok &= EVP_EncryptUpdate(cctx, ct, &len, pt, ptlen);
    ok &= EVP_EncryptFinal_ex(cctx, ct + len, &len);
    ok &= EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(cctx);
    return ok;
}

static int aead_decrypt(const EVP_CIPHER *cipher, const uint8_t key[16], const uint8_t iv[12],
                        const uint8_t *ct, int ctlen, const uint8_t tag[16], uint8_t *pt) {
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    int len = 0, ok = 1;
    ok &= EVP_DecryptInit_ex(cctx, cipher, NULL, NULL, NULL);
    ok &= EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    ok &= EVP_DecryptInit_ex(cctx, NULL, NULL, key, iv);
    ok &= EVP_DecryptUpdate(cctx, pt, &len, ct, ctlen);
    ok &= EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag);
    ok &= EVP_DecryptFinal_ex(cctx, pt + len, &len);
    EVP_CIPHER_CTX_free(cctx);
    return ok;
}

/* Single full protocol handshake (returns 1 on mutual accept with matching SK, 0 on reject) */
typedef struct {
    int fault_mode; /* 0=honest, 1=bad_IDG, 2=stale_TS, 3=bad_ED, 4=bad_tagG, 5=bad_tagD, 6=bad_WD */
    int online_pk;
    double dev_us;
    double gw_us;
    int sk_match;
} RunOutcome;

static int execute_handshake(const EC_GROUP *grp, const EVP_MD *md, const EC_POINT *Ppub,
                             const DeviceNVM *nvm, const uint8_t puf_noisy[96],
                             const GatewayState *gw, uint32_t ts_now, uint32_t delta_t,
                             RunOutcome *out) {
    BN_CTX *ctx = BN_CTX_new();
    const BIGNUM *order = EC_GROUP_get0_order(grp);
    int online = out->online_pk;
    out->sk_match = 0;

    /* Wire buffers: M1 (69 cached / 102 online), M2 (69 / 102), M3 (32) */
    uint8_t m1[102], m2[102], m3[32];
    size_t m1_len = online ? 102 : 69;
    size_t m2_len = online ? 102 : 69;
    uint8_t tr_d[172], tr_g[172];
    size_t tr_len = online ? (16 + 16 + 33 + 33 + 33 + 33 + 4 + 4) : (16 + 16 + 33 + 33 + 4 + 4);

    /* Device ephemeral state from initiation through gateway confirmation */
    uint8_t R_D[32], mask_D[32], t_bytes[32], skd_b[32], eph_in[64], ed_raw[32];
    BIGNUM *x_D = BN_new(), *t_D = BN_new(), *sk_D = BN_new(), *eD_hat = BN_new();
    EC_POINT *E_D = EC_POINT_new(grp), *E_G_d = EC_POINT_new(grp), *PK_G_d = EC_POINT_new(grp);
    EC_POINT *K1_d = EC_POINT_new(grp), *K2_d = EC_POINT_new(grp), *K3_d = EC_POINT_new(grp);
    uint8_t sk_d[32], kc_d[32];

    /* Gateway ephemeral state through device confirmation */
    uint8_t eg_raw[32], skg_b[32], sk_g[32], kc_g[32];
    BIGNUM *eG_hat = BN_new();
    EC_POINT *E_D_g = EC_POINT_new(grp), *E_G = EC_POINT_new(grp), *PK_D_g = EC_POINT_new(grp);
    EC_POINT *K1_g = EC_POINT_new(grp), *K2_g = EC_POINT_new(grp), *K3_g = EC_POINT_new(grp);

    int accepted = 0;

    /* Device initiation: D -> G */
    double td0 = now_us();
    fe_rep_sim(md, puf_noisy, nvm->P_D, R_D);
    hash_to_scalar_nonzero(md, "sk", R_D, 32, order, ctx, x_D);
    hash_labeled(md, "mask", R_D, 32, mask_D);
    for (int j = 0; j < 32; j++) t_bytes[j] = nvm->ct_D[j] ^ mask_D[j];
    BN_bin2bn(t_bytes, 32, t_D);
    BN_mod(t_D, t_D, order, ctx);
    BN_mod_add(sk_D, x_D, t_D, order, ctx);

    RAND_bytes(ed_raw, 32);
    BN_bn2binpad(sk_D, skd_b, 32);
    memcpy(eph_in, ed_raw, 32); memcpy(eph_in + 32, skd_b, 32);
    hash_to_scalar_nonzero(md, "eph", eph_in, 64, order, ctx, eD_hat);
    EC_POINT_mul(grp, E_D, eD_hat, NULL, NULL, ctx);

    /* Serialize M1 = <ID_D, ID_G, [W_D], E_D, TS_D> */
    uint32_t ts_d = (out->fault_mode == 2) ? (ts_now - delta_t - 50) : ts_now;
    size_t off = 0;
    memcpy(m1 + off, nvm->id, 16); off += 16;
    memcpy(m1 + off, gw->id, 16);  off += 16;
    if (online) { memcpy(m1 + off, nvm->W_D, 33); off += 33; }
    uint8_t ed_bytes[33];
    point_encode(grp, E_D, ed_bytes, ctx);
    memcpy(m1 + off, ed_bytes, 33); off += 33;
    put_be32(m1 + off, ts_d); off += 4;
    double td1 = now_us() - td0;

    /* Optional fault injection on wire M1 */
    if (out->fault_mode == 1) m1[16] ^= 0xFF;               /* cross-GW relay: alter ID_G */
    if (out->fault_mode == 3) { memset(m1 + (online ? 65 : 32), 0x00, 33); } /* invalid point */
    if (out->fault_mode == 6 && online) m1[32 + 10] ^= 0x01; /* corrupt W_D */

    /* Gateway response: G -> D */
    double tg0 = now_us();
    size_t goff = 0;
    const uint8_t *rx_idd = m1 + goff; goff += 16;
    const uint8_t *rx_idg = m1 + goff; goff += 16;
    const uint8_t *rx_wd  = online ? (m1 + goff) : NULL; if (online) goff += 33;
    const uint8_t *rx_ed  = m1 + goff; goff += 33;
    uint32_t rx_tsd = get_be32(m1 + goff);

    int gw_ok = 1;
    if (CRYPTO_memcmp(rx_idg, gw->id, 16) != 0) gw_ok = 0;
    if (CRYPTO_memcmp(rx_idd, gw->expected_dev_id, 16) != 0) gw_ok = 0;
    if (ts_now > rx_tsd ? (ts_now - rx_tsd > delta_t) : (rx_tsd - ts_now > delta_t)) gw_ok = 0;
    if (gw_ok && !point_decode_validate(grp, rx_ed, E_D_g, ctx)) gw_ok = 0;

    if (gw_ok) {
        if (online) {
            EC_POINT *W_D_pt = EC_POINT_new(grp), *tmp = EC_POINT_new(grp);
            BIGNUM *lamD = BN_new();
            uint8_t Z_D[32];
            if (!point_decode_validate(grp, rx_wd, W_D_pt, ctx)) {
                gw_ok = 0;
            } else {
                compute_Z(grp, md, Ppub, rx_idd, ctx, Z_D);
                compute_lambda(md, rx_wd, Z_D, order, ctx, lamD);
                EC_POINT_mul(grp, tmp, NULL, Ppub, lamD, ctx);
                EC_POINT_add(grp, PK_D_g, W_D_pt, tmp, ctx);
            }
            EC_POINT_free(W_D_pt); EC_POINT_free(tmp); BN_free(lamD);
        } else {
            if (!point_decode_validate(grp, gw->PK_D_cached, PK_D_g, ctx)) gw_ok = 0;
        }
    }

    if (!gw_ok) {
        double tg_abort = now_us() - tg0;
        out->dev_us = td1; out->gw_us = tg_abort;
        goto cleanup;
    }

    RAND_bytes(eg_raw, 32);
    BN_bn2binpad(gw->sk_G, skg_b, 32);
    memcpy(eph_in, eg_raw, 32); memcpy(eph_in + 32, skg_b, 32);
    hash_to_scalar_nonzero(md, "eph", eph_in, 64, order, ctx, eG_hat);
    EC_POINT_mul(grp, E_G, eG_hat, NULL, NULL, ctx);

    EC_POINT_mul(grp, K1_g, NULL, E_D_g,  eG_hat,   ctx);
    EC_POINT_mul(grp, K2_g, NULL, PK_D_g, eG_hat,   ctx);
    EC_POINT_mul(grp, K3_g, NULL, E_D_g,  gw->sk_G, ctx);

    uint8_t eg_bytes[33];
    point_encode(grp, E_G, eg_bytes, ctx);
    uint32_t ts_g = ts_now;

    /* Exact transcript tr = <ID_D, ID_G, [W_D, W_G], E_D, E_G, TS_D, TS_G> */
    size_t toff = 0;
    memcpy(tr_g + toff, rx_idd, 16); toff += 16;
    memcpy(tr_g + toff, rx_idg, 16); toff += 16;
    if (online) { memcpy(tr_g + toff, rx_wd, 33); toff += 33; memcpy(tr_g + toff, gw->W_G, 33); toff += 33; }
    memcpy(tr_g + toff, rx_ed, 33);    toff += 33;
    memcpy(tr_g + toff, eg_bytes, 33); toff += 33;
    put_be32(tr_g + toff, rx_tsd);     toff += 4;
    put_be32(tr_g + toff, ts_g);       toff += 4;

    uint8_t kdf_buf[99 + 172];
    point_encode(grp, K1_g, kdf_buf,      ctx);
    point_encode(grp, K2_g, kdf_buf + 33, ctx);
    point_encode(grp, K3_g, kdf_buf + 66, ctx);
    memcpy(kdf_buf + 99, tr_g, tr_len);
    hash_labeled(md, "sess", kdf_buf, 99 + tr_len, sk_g);
    hash_labeled(md, "conf", kdf_buf, 99 + tr_len, kc_g);

    uint8_t tagG[32];
    hmac_labeled(md, kc_g, "tagGW", tr_g, tr_len, tagG);

    /* Serialize M2 = <[W_G], E_G, tagG, TS_G> */
    size_t m2o = 0;
    if (online) { memcpy(m2 + m2o, gw->W_G, 33); m2o += 33; }
    memcpy(m2 + m2o, eg_bytes, 33); m2o += 33;
    memcpy(m2 + m2o, tagG, 32);     m2o += 32;
    put_be32(m2 + m2o, ts_g);

    /* Immediate zeroization of gateway ephemeral state */
    OPENSSL_cleanse(eg_raw, sizeof(eg_raw));
    OPENSSL_cleanse(skg_b, sizeof(skg_b));
    OPENSSL_cleanse(eph_in, sizeof(eph_in));
    OPENSSL_cleanse(kdf_buf, sizeof(kdf_buf));
    BN_clear(eG_hat);
    double tg1 = now_us() - tg0;

    if (out->fault_mode == 4) m2[online ? 66 : 33] ^= 0x01; /* tamper tagG */

    /* Device confirmation: verify M2 and send M3 */
    double td2_0 = now_us();
    size_t doff = 0;
    const uint8_t *rx_wg   = online ? (m2 + doff) : NULL; if (online) doff += 33;
    const uint8_t *rx_eg   = m2 + doff; doff += 33;
    const uint8_t *rx_tagg = m2 + doff; doff += 32;
    uint32_t rx_tsg = get_be32(m2 + doff);

    int dev_ok = 1;
    if (ts_now > rx_tsg ? (ts_now - rx_tsg > delta_t) : (rx_tsg - ts_now > delta_t)) dev_ok = 0;
    if (dev_ok && !point_decode_validate(grp, rx_eg, E_G_d, ctx)) dev_ok = 0;

    if (dev_ok) {
        if (online) {
            EC_POINT *W_G_pt = EC_POINT_new(grp), *tmp = EC_POINT_new(grp);
            BIGNUM *lamG = BN_new();
            uint8_t Z_G[32];
            if (!point_decode_validate(grp, rx_wg, W_G_pt, ctx)) {
                dev_ok = 0;
            } else {
                compute_Z(grp, md, Ppub, gw->id, ctx, Z_G);
                compute_lambda(md, rx_wg, Z_G, order, ctx, lamG);
                EC_POINT_mul(grp, tmp, NULL, Ppub, lamG, ctx);
                EC_POINT_add(grp, PK_G_d, W_G_pt, tmp, ctx);
            }
            EC_POINT_free(W_G_pt); EC_POINT_free(tmp); BN_free(lamG);
        } else {
            if (!point_decode_validate(grp, nvm->PK_G_cached, PK_G_d, ctx)) dev_ok = 0;
        }
    }

    if (dev_ok) {
        EC_POINT_mul(grp, K1_d, NULL, E_G_d,  eD_hat, ctx);
        EC_POINT_mul(grp, K2_d, NULL, E_G_d,  sk_D,   ctx);
        EC_POINT_mul(grp, K3_d, NULL, PK_G_d, eD_hat, ctx);

        size_t dto = 0;
        memcpy(tr_d + dto, nvm->id, 16); dto += 16;
        memcpy(tr_d + dto, gw->id, 16);  dto += 16;
        if (online) { memcpy(tr_d + dto, nvm->W_D, 33); dto += 33; memcpy(tr_d + dto, rx_wg, 33); dto += 33; }
        memcpy(tr_d + dto, ed_bytes, 33); dto += 33;
        memcpy(tr_d + dto, rx_eg, 33);    dto += 33;
        put_be32(tr_d + dto, ts_d);       dto += 4;
        put_be32(tr_d + dto, rx_tsg);     dto += 4;

        point_encode(grp, K1_d, kdf_buf,      ctx);
        point_encode(grp, K2_d, kdf_buf + 33, ctx);
        point_encode(grp, K3_d, kdf_buf + 66, ctx);
        memcpy(kdf_buf + 99, tr_d, tr_len);
        hash_labeled(md, "sess", kdf_buf, 99 + tr_len, sk_d);
        hash_labeled(md, "conf", kdf_buf, 99 + tr_len, kc_d);

        uint8_t tagG_exp[32];
        hmac_labeled(md, kc_d, "tagGW", tr_d, tr_len, tagG_exp);
        if (CRYPTO_memcmp(rx_tagg, tagG_exp, 32) != 0) {
            dev_ok = 0;
        } else {
            hmac_labeled(md, kc_d, "tagDev", tr_d, tr_len, m3);
        }
        OPENSSL_cleanse(tagG_exp, sizeof(tagG_exp));
    }

    /* Clear device transient and reconstructed secrets before the acceptance decision. */
    OPENSSL_cleanse(R_D, sizeof(R_D));
    OPENSSL_cleanse(mask_D, sizeof(mask_D));
    OPENSSL_cleanse(t_bytes, sizeof(t_bytes));
    OPENSSL_cleanse(skd_b, sizeof(skd_b));
    OPENSSL_cleanse(ed_raw, sizeof(ed_raw));
    OPENSSL_cleanse(eph_in, sizeof(eph_in));
    OPENSSL_cleanse(kc_d, sizeof(kc_d));
    OPENSSL_cleanse(kdf_buf, sizeof(kdf_buf));
    BN_clear(x_D); BN_clear(t_D); BN_clear(sk_D); BN_clear(eD_hat);
    double td2 = now_us() - td2_0;

    if (!dev_ok) {
        out->dev_us = td1 + td2; out->gw_us = tg1;
        goto cleanup;
    }

    if (out->fault_mode == 5) m3[0] ^= 0x01; /* tamper tagD */

    /* Gateway confirmation: verify M3 */
    double tg2_0 = now_us();
    uint8_t tagD_exp[32];
    hmac_labeled(md, kc_g, "tagDev", tr_g, tr_len, tagD_exp);
    int gw_fin_ok = (CRYPTO_memcmp(m3, tagD_exp, 32) == 0);
    OPENSSL_cleanse(tagD_exp, sizeof(tagD_exp));
    OPENSSL_cleanse(kc_g, sizeof(kc_g));
    double tg2 = now_us() - tg2_0;

    out->dev_us = td1 + td2;
    out->gw_us  = tg1 + tg2;

    if (gw_fin_ok) {
        accepted = 1;
        out->sk_match = (CRYPTO_memcmp(sk_d, sk_g, 32) == 0);
    }

cleanup:
    OPENSSL_cleanse(sk_d, sizeof(sk_d));
    OPENSSL_cleanse(sk_g, sizeof(sk_g));
    OPENSSL_cleanse(kc_d, sizeof(kc_d));
    OPENSSL_cleanse(kc_g, sizeof(kc_g));
    BN_clear_free(x_D); BN_clear_free(t_D); BN_clear_free(sk_D); BN_clear_free(eD_hat);
    BN_clear_free(eG_hat);
    EC_POINT_free(E_D); EC_POINT_free(E_G_d); EC_POINT_free(PK_G_d);
    EC_POINT_free(K1_d); EC_POINT_free(K2_d); EC_POINT_free(K3_d);
    EC_POINT_free(E_D_g); EC_POINT_free(E_G); EC_POINT_free(PK_D_g);
    EC_POINT_free(K1_g); EC_POINT_free(K2_g); EC_POINT_free(K3_g);
    BN_CTX_free(ctx);
    (void)m1_len; (void)m2_len;
    return accepted;
}

typedef struct {
    int trials, ok, enroll_verify_ok;
    int neg_tests_passed, neg_tests_total;
    Stats dev, gw, total;
} SuiteResult;

static SuiteResult run_suite(int nid, const EVP_MD *md, int online_pk, int n_trials) {
    EC_GROUP *grp = EC_GROUP_new_by_curve_name(nid);
    BN_CTX *ctx = BN_CTX_new();
    const BIGNUM *order = EC_GROUP_get0_order(grp);

    /* Setup (KGC) */
    BIGNUM *mk = BN_new();
    bn_rand_nonzero(mk, order);
    EC_POINT *Ppub = EC_POINT_new(grp);
    EC_POINT_mul(grp, Ppub, mk, NULL, NULL, ctx);

    /* Algorithm 1 Enrollment: Device D */
    DeviceNVM nvm;
    memset(&nvm, 0, sizeof(nvm));
    RAND_bytes(nvm.id, 16);
    RAND_bytes(nvm.c_D, 16);
    uint8_t puf_golden[96];
    RAND_bytes(puf_golden, 96);

    uint8_t R_D[32], mask_D[32], Z_D[32], t_bytes[32];
    fe_gen_sim(md, puf_golden, R_D, nvm.P_D);
    BIGNUM *x_D = BN_new(), *w_D = BN_new(), *lam_D = BN_new(), *t_D = BN_new();
    hash_to_scalar_nonzero(md, "sk", R_D, 32, order, ctx, x_D);
    EC_POINT *X_D = EC_POINT_new(grp), *wDG = EC_POINT_new(grp), *W_D = EC_POINT_new(grp);
    EC_POINT_mul(grp, X_D, x_D, NULL, NULL, ctx);

    /* KGC issues partial key */
    compute_Z(grp, md, Ppub, nvm.id, ctx, Z_D);
    bn_rand_nonzero(w_D, order);
    EC_POINT_mul(grp, wDG, w_D, NULL, NULL, ctx);
    EC_POINT_add(grp, W_D, wDG, X_D, ctx);
    point_encode(grp, W_D, nvm.W_D, ctx);
    compute_lambda(md, nvm.W_D, Z_D, order, ctx, lam_D);
    BN_mod_mul(t_D, lam_D, mk, order, ctx);
    BN_mod_add(t_D, t_D, w_D, order, ctx);

    /* Algorithm 1 line 8: Device verifies t_D*G + X_D == W_D + lam_D*P_pub */
    EC_POINT *lhs = EC_POINT_new(grp), *rhs = EC_POINT_new(grp), *tmp1 = EC_POINT_new(grp);
    EC_POINT_mul(grp, tmp1, t_D, NULL, NULL, ctx);
    EC_POINT_add(grp, lhs, tmp1, X_D, ctx);
    EC_POINT_mul(grp, tmp1, NULL, Ppub, lam_D, ctx);
    EC_POINT_add(grp, rhs, W_D, tmp1, ctx);
    int enroll_ok = (EC_POINT_cmp(grp, lhs, rhs, ctx) == 0);

    /* Device masks t_D and stores ONLY ct_D in NVM, zeroizing all enrollment secrets */
    hash_labeled(md, "mask", R_D, 32, mask_D);
    BN_bn2binpad(t_D, t_bytes, 32);
    for (int i = 0; i < 32; i++) nvm.ct_D[i] = t_bytes[i] ^ mask_D[i];
    uint8_t pkD_bytes[33];
    point_encode(grp, rhs, pkD_bytes, ctx); /* PK_D = W_D + lam_D*P_pub */

    OPENSSL_cleanse(R_D, sizeof(R_D));
    OPENSSL_cleanse(mask_D, sizeof(mask_D));
    OPENSSL_cleanse(t_bytes, sizeof(t_bytes));
    BN_clear_free(x_D); BN_clear_free(w_D); BN_clear_free(t_D); BN_free(lam_D);
    EC_POINT_free(X_D); EC_POINT_free(wDG); EC_POINT_free(W_D);
    EC_POINT_free(lhs); EC_POINT_free(rhs); EC_POINT_free(tmp1);

    /* Algorithm 1 Enrollment: Gateway G */
    GatewayState gw;
    memset(&gw, 0, sizeof(gw));
    RAND_bytes(gw.id, 16);
    memcpy(gw.expected_dev_id, nvm.id, 16);
    memcpy(gw.PK_D_cached, pkD_bytes, 33);
    BIGNUM *x_G = BN_new(), *w_G = BN_new(), *lam_G = BN_new(), *t_G = BN_new();
    gw.sk_G = BN_new();
    bn_rand_nonzero(x_G, order); bn_rand_nonzero(w_G, order);
    EC_POINT *X_G = EC_POINT_new(grp), *wGG = EC_POINT_new(grp), *W_G = EC_POINT_new(grp), *PK_G = EC_POINT_new(grp), *tpt = EC_POINT_new(grp);
    EC_POINT_mul(grp, X_G, x_G, NULL, NULL, ctx);
    EC_POINT_mul(grp, wGG, w_G, NULL, NULL, ctx);
    EC_POINT_add(grp, W_G, wGG, X_G, ctx);
    point_encode(grp, W_G, gw.W_G, ctx);
    uint8_t Z_G[32];
    compute_Z(grp, md, Ppub, gw.id, ctx, Z_G);
    compute_lambda(md, gw.W_G, Z_G, order, ctx, lam_G);
    BN_mod_mul(t_G, lam_G, mk, order, ctx);
    BN_mod_add(t_G, t_G, w_G, order, ctx);
    BN_mod_add(gw.sk_G, x_G, t_G, order, ctx);
    EC_POINT_mul(grp, tpt, NULL, Ppub, lam_G, ctx);
    EC_POINT_add(grp, PK_G, W_G, tpt, ctx);
    point_encode(grp, PK_G, nvm.PK_G_cached, ctx);
    BN_clear_free(x_G); BN_clear_free(w_G); BN_clear_free(t_G); BN_free(lam_G);
    EC_POINT_free(X_G); EC_POINT_free(wGG); EC_POINT_free(W_G); EC_POINT_free(PK_G); EC_POINT_free(tpt);

    /* Run 2,000 honest handshakes with fresh correctable PUF noise per trial */
    double *a_dev = malloc(sizeof(double) * n_trials);
    double *a_gw  = malloc(sizeof(double) * n_trials);
    double *a_tot = malloc(sizeof(double) * n_trials);
    int ok_cnt = 0;
    uint32_t ts_now = 1764660000u, delta_t = 30u;

    for (int i = 0; i < n_trials; i++) {
        uint8_t puf_noisy[96];
        inject_correctable_noise(puf_golden, puf_noisy, 16); /* 16 fresh bit flips within ECC radius */
        RunOutcome ro = { 0, online_pk, 0, 0, 0 };
        int acc = execute_handshake(grp, md, Ppub, &nvm, puf_noisy, &gw, ts_now + (uint32_t)(i & 7), delta_t, &ro);
        if (acc && ro.sk_match) ok_cnt++;
        a_dev[i] = ro.dev_us;
        a_gw[i]  = ro.gw_us;
        a_tot[i] = ro.dev_us + ro.gw_us;
        OPENSSL_cleanse(puf_noisy, sizeof(puf_noisy));
    }

    /* Run 6 negative security tests (5 for cached, 6 for online) */
    int neg_total = online_pk ? 6 : 5;
    int neg_pass = 0;
    for (int f = 1; f <= neg_total; f++) {
        uint8_t puf_noisy[96];
        inject_correctable_noise(puf_golden, puf_noisy, 8);
        RunOutcome ro = { f, online_pk, 0, 0, 0 };
        int acc = execute_handshake(grp, md, Ppub, &nvm, puf_noisy, &gw, ts_now, delta_t, &ro);
        if (!acc) neg_pass++; /* A negative test passes when the handshake is rejected. */
        OPENSSL_cleanse(puf_noisy, sizeof(puf_noisy));
    }

    SuiteResult sr;
    sr.trials = n_trials;
    sr.ok = ok_cnt;
    sr.enroll_verify_ok = enroll_ok;
    sr.neg_tests_passed = neg_pass;
    sr.neg_tests_total  = neg_total;
    sr.dev   = summarize(a_dev, n_trials);
    sr.gw    = summarize(a_gw, n_trials);
    sr.total = summarize(a_tot, n_trials);

    free(a_dev); free(a_gw); free(a_tot);
    BN_clear_free(gw.sk_G); BN_clear_free(mk);
    EC_POINT_free(Ppub); EC_GROUP_free(grp); BN_CTX_free(ctx);
    OPENSSL_cleanse(puf_golden, sizeof(puf_golden));
    return sr;
}

static void bench_prims(int nid, const EVP_MD *md, const EVP_CIPHER *aead, int n,
                        Stats *s_gen, Stats *s_pt, Stats *s_add,
                        Stats *s_h, Stats *s_hm, Stats *s_fe, Stats *s_aead_enc, Stats *s_aead_dec) {
    EC_GROUP *grp = EC_GROUP_new_by_curve_name(nid);
    BN_CTX *ctx = BN_CTX_new();
    const BIGNUM *order = EC_GROUP_get0_order(grp);
    BIGNUM *k1 = BN_new(), *k2 = BN_new();
    bn_rand_nonzero(k1, order); bn_rand_nonzero(k2, order);
    EC_POINT *P = EC_POINT_new(grp), *Q = EC_POINT_new(grp), *R = EC_POINT_new(grp);
    EC_POINT_mul(grp, P, k1, NULL, NULL, ctx);
    EC_POINT_mul(grp, Q, k2, NULL, NULL, ctx);

    uint8_t buf[128], out[32], key[32], iv[12], pt[128], ct[128], dec[128], tag[16];
    uint8_t puf_g[96], helper[96], puf_n[96], seed[32];
    RAND_bytes(buf, sizeof(buf)); RAND_bytes(key, sizeof(key));
    RAND_bytes(iv, sizeof(iv)); RAND_bytes(pt, sizeof(pt));
    RAND_bytes(puf_g, sizeof(puf_g));
    fe_gen_sim(md, puf_g, seed, helper);
    inject_correctable_noise(puf_g, puf_n, 12);

    for (int i = 0; i < 100; i++) {
        EC_POINT_mul(grp, R, NULL, P, k2, ctx);
        hash_fn(md, buf, 128, out);
    }

    double *ag = malloc(sizeof(double)*n), *ap = malloc(sizeof(double)*n), *aa = malloc(sizeof(double)*n);
    double *ah = malloc(sizeof(double)*n), *ahm = malloc(sizeof(double)*n), *afe = malloc(sizeof(double)*n);
    double *ae = malloc(sizeof(double)*n), *ad = malloc(sizeof(double)*n);

    for (int i = 0; i < n; i++) {
        double t0 = now_us(); EC_POINT_mul(grp, R, k1, NULL, NULL, ctx); ag[i] = now_us() - t0;
        t0 = now_us(); EC_POINT_mul(grp, R, NULL, P, k2, ctx);           ap[i] = now_us() - t0;
        t0 = now_us(); EC_POINT_add(grp, R, P, Q, ctx);                  aa[i] = now_us() - t0;
        t0 = now_us(); hash_fn(md, buf, 128, out);                       ah[i] = now_us() - t0;
        t0 = now_us(); hmac_labeled(md, key, "tagGW", buf, 128, out);    ahm[i] = now_us() - t0;
        t0 = now_us(); fe_rep_sim(md, puf_n, helper, out);               afe[i] = now_us() - t0;
        t0 = now_us(); aead_encrypt(aead, key, iv, pt, 128, ct, tag);    ae[i] = now_us() - t0;
        t0 = now_us(); aead_decrypt(aead, key, iv, ct, 128, tag, dec);   ad[i] = now_us() - t0;
    }

    *s_gen = summarize(ag, n); *s_pt = summarize(ap, n); *s_add = summarize(aa, n);
    *s_h = summarize(ah, n); *s_hm = summarize(ahm, n); *s_fe = summarize(afe, n);
    *s_aead_enc = summarize(ae, n); *s_aead_dec = summarize(ad, n);

    free(ag); free(ap); free(aa); free(ah); free(ahm); free(afe); free(ae); free(ad);
    BN_clear_free(k1); BN_clear_free(k2);
    EC_POINT_free(P); EC_POINT_free(Q); EC_POINT_free(R);
    EC_GROUP_free(grp); BN_CTX_free(ctx);
}

static void bench_x25519(int n, Stats *s_kg, Stats *s_dh) {
    double *ak = malloc(sizeof(double)*n), *ad = malloc(sizeof(double)*n);
    EVP_PKEY *peer = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    EVP_PKEY *self = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    uint8_t sec[32]; size_t slen = 32;
    for (int i = 0; i < n; i++) {
        double t0 = now_us();
        EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
        ak[i] = now_us() - t0; EVP_PKEY_free(k);
        t0 = now_us();
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(self, NULL);
        EVP_PKEY_derive_init(pctx); EVP_PKEY_derive_set_peer(pctx, peer);
        slen = 32; EVP_PKEY_derive(pctx, sec, &slen); EVP_PKEY_CTX_free(pctx);
        ad[i] = now_us() - t0;
    }
    *s_kg = summarize(ak, n); *s_dh = summarize(ad, n);
    EVP_PKEY_free(peer); EVP_PKEY_free(self); free(ak); free(ad);
}

static void print_stats(const char *name, Stats s, int comma) {
    printf("    \"%s\": {\"median\": %.3f, \"mean\": %.3f, \"p95\": %.3f}%s\n",
           name, s.median, s.mean, s.p95, comma ? "," : "");
}

static void print_suite(const char *name, SuiteResult r, int comma) {
    printf("    \"%s\": {\n", name);
    printf("      \"trials\": %d, \"ok\": %d, \"enroll_verify_ok\": %d,\n", r.trials, r.ok, r.enroll_verify_ok);
    printf("      \"negative_tests_passed\": %d, \"negative_tests_total\": %d,\n", r.neg_tests_passed, r.neg_tests_total);
    printf("      \"device_us\": {\"median\": %.3f, \"mean\": %.3f, \"p95\": %.3f},\n", r.dev.median, r.dev.mean, r.dev.p95);
    printf("      \"gateway_us\": {\"median\": %.3f, \"mean\": %.3f, \"p95\": %.3f},\n", r.gw.median, r.gw.mean, r.gw.p95);
    printf("      \"total_us\": {\"median\": %.3f, \"mean\": %.3f, \"p95\": %.3f}\n", r.total.median, r.total.mean, r.total.p95);
    printf("    }%s\n", comma ? "," : "");
}

int main(void) {
    const int N_PRIM = 5000;
    const int N_HAND = 2000;
    char cpu_model[256];
    read_cpu_model(cpu_model, sizeof(cpu_model));

    /* Check if OpenSSL supports sm4-gcm; fallback to aes-128-gcm if absent */
    const EVP_CIPHER *sm4_aead = EVP_get_cipherbyname("SM4-GCM");
    const char *sm4_aead_name = "SM4-GCM";
    if (!sm4_aead) {
        sm4_aead = EVP_aes_128_gcm();
        sm4_aead_name = "AES-128-GCM (fallback)";
    }

    Stats sm2_gen, sm2_pt, sm2_add, sm3_h, sm3_hm, sm3_fe, sm4_enc, sm4_dec;
    Stats p256_gen, p256_pt, p256_add, sha_h, sha_hm, sha_fe, aes_enc, aes_dec;
    Stats x_kg, x_dh;

    bench_prims(NID_sm2, EVP_sm3(), sm4_aead, N_PRIM, &sm2_gen, &sm2_pt, &sm2_add, &sm3_h, &sm3_hm, &sm3_fe, &sm4_enc, &sm4_dec);
    bench_prims(NID_X9_62_prime256v1, EVP_sha256(), EVP_aes_128_gcm(), N_PRIM, &p256_gen, &p256_pt, &p256_add, &sha_h, &sha_hm, &sha_fe, &aes_enc, &aes_dec);
    bench_x25519(N_PRIM, &x_kg, &x_dh);

    SuiteResult sr_sm2_c  = run_suite(NID_sm2, EVP_sm3(), 0, N_HAND);
    SuiteResult sr_sm2_o  = run_suite(NID_sm2, EVP_sm3(), 1, N_HAND);
    SuiteResult sr_p256_c = run_suite(NID_X9_62_prime256v1, EVP_sha256(), 0, N_HAND);
    SuiteResult sr_p256_o = run_suite(NID_X9_62_prime256v1, EVP_sha256(), 1, N_HAND);

    /* Software FE.Gen and FE.Rep with independent simulated bit flips (2000 trials per BER) */
    double bers[4] = { 0.0, 0.005, 0.01, 0.02 };
    int ber_ok[4] = { 0, 0, 0, 0 };
    uint8_t ref_puf[96], ref_seed[32], ref_helper[96], noisy[96], rec_seed[32];
    RAND_bytes(ref_puf, 96);
    fe_gen_sim(EVP_sm3(), ref_puf, ref_seed, ref_helper);
    for (int bi = 0; bi < 4; bi++) {
        for (int t = 0; t < N_HAND; t++) {
            inject_ber_noise(ref_puf, noisy, bers[bi]);
            fe_rep_sim(EVP_sm3(), noisy, ref_helper, rec_seed);
            if (CRYPTO_memcmp(ref_seed, rec_seed, 32) == 0) ber_ok[bi]++;
        }
    }

    /* Unified operation-cost pricing for Zhang et al. (2026) on identical SM2+SM3 primitives:
       Sec 4.4 Auth: each side = 1 sign (1*T_gen) + 1 verify (v1*G + v2*pk -> 1*T_gen + 1*T_pt + 1*T_add) + 3*T_h
       Zhang Section 4.4 also computes pk_peer = W + lambda*P_pub (1*T_pt + 1*T_add) if uncached!
       Operation counts follow Zhang Table 2 (1 T_smec sign + 2 T_smec + 1 T_paec verify -> 2*T_gen + 1*T_pt + 1*T_add per side).
       Sec 4.5 SED first 128-B packet:
         Device: SM2 enc (1*T_gen + 1*T_pt) + SM2 sign (1*T_gen) + SM4 enc (sm4_enc) + 1*T_h
         Gateway: SM2 dec (1*T_pt) + SM2 verify (1*T_gen + 1*T_pt + 1*T_add) + SM4 dec (sm4_dec) + 1*T_h */
    double Tmg = sm2_gen.median, Tmp = sm2_pt.median, Ta = sm2_add.median, Th = sm3_h.median;
    double z_auth_side = 2*Tmg + 1*Tmp + Ta + 3*Th;
    double z_auth_tot  = 2 * z_auth_side;
    double z_sed_dev   = z_auth_side + 2*Tmg + 1*Tmp + Th + sm4_enc.median;
    double z_sed_gw    = z_auth_side + 1*Tmg + 2*Tmp + Ta + Th + sm4_dec.median;
    double z_sed_tot   = z_sed_dev + z_sed_gw;

    /* PCL-AKA Endpoint B = handshake + first 128-B AEAD encrypt (device) + decrypt (gateway) */
    double pcl_sm2_c_epb = sr_sm2_c.total.median + sm4_enc.median + sm4_dec.median;
    double pcl_sm2_o_epb = sr_sm2_o.total.median + sm4_enc.median + sm4_dec.median;
    double pcl_p256_c_epb = sr_p256_c.total.median + aes_enc.median + aes_dec.median;

    /* Zhang et al. Table 3 operation-cost model projection (ms) */
    double z3_tm = 10.0426, z3_ta = 0.0833;
    double p_z_auth_tot = 6*z3_tm + 2*z3_ta;
    double p_z_sed_tot  = 12*z3_tm + 3*z3_ta;
    double p_pcl_c_tot  = 8*z3_tm;
    double p_pcl_o_tot  = 10*z3_tm + 2*z3_ta;

    printf("{\n");
    printf("  \"cpu_model\": \"%s\",\n", cpu_model);
    printf("  \"openssl_version\": \"%s\",\n", OpenSSL_version(OPENSSL_VERSION));
    printf("  \"sm4_aead_cipher\": \"%s\",\n", sm4_aead_name);
    printf("  \"fe_mode\": \"software_code_offset_3x_rep_with_real_gen_and_noise\",\n");
    printf("  \"n_prim\": %d, \"n_handshake\": %d,\n", N_PRIM, N_HAND);
    printf("  \"fe_ber_study_2000_trials\": [\n");
    for (int bi = 0; bi < 4; bi++) {
        printf("    {\"ber\": %.4f, \"recovered\": %d, \"trials\": %d, \"failure_rate\": %.5f}%s\n",
               bers[bi], ber_ok[bi], N_HAND, 1.0 - (double)ber_ok[bi]/(double)N_HAND, bi < 3 ? "," : "");
    }
    printf("  ],\n");
    printf("  \"primitives_us\": {\n");
    print_stats("sm2_mul_gen", sm2_gen, 1);
    print_stats("sm2_mul_pt",  sm2_pt, 1);
    print_stats("sm2_add",     sm2_add, 1);
    print_stats("sm3",         sm3_h, 1);
    print_stats("hmac_sm3",    sm3_hm, 1);
    print_stats("fe_rep_sm3",  sm3_fe, 1);
    print_stats("sm4_gcm_128B_enc", sm4_enc, 1);
    print_stats("sm4_gcm_128B_dec", sm4_dec, 1);
    print_stats("p256_mul_gen", p256_gen, 1);
    print_stats("p256_mul_pt",  p256_pt, 1);
    print_stats("p256_add",     p256_add, 1);
    print_stats("sha256",       sha_h, 1);
    print_stats("hmac_sha256",  sha_hm, 1);
    print_stats("fe_rep_sha256", sha_fe, 1);
    print_stats("aes128_gcm_128B_enc", aes_enc, 1);
    print_stats("aes128_gcm_128B_dec", aes_dec, 1);
    print_stats("x25519_keygen", x_kg, 1);
    print_stats("x25519_derive", x_dh, 0);
    printf("  },\n");
    printf("  \"handshakes\": {\n");
    print_suite("pcl_sm2_cached",  sr_sm2_c, 1);
    print_suite("pcl_sm2_online",  sr_sm2_o, 1);
    print_suite("pcl_p256_cached", sr_p256_c, 1);
    print_suite("pcl_p256_online", sr_p256_o, 0);
    printf("  },\n");
    printf("  \"endpoint_comparisons_us\": {\n");
    printf("    \"zhang2026_auth_only_side\": %.3f,\n", z_auth_side);
    printf("    \"zhang2026_auth_only_total\": %.3f,\n", z_auth_tot);
    printf("    \"zhang2026_auth_plus_sed_dev\": %.3f,\n", z_sed_dev);
    printf("    \"zhang2026_auth_plus_sed_gw\": %.3f,\n", z_sed_gw);
    printf("    \"zhang2026_auth_plus_sed_total\": %.3f,\n", z_sed_tot);
    printf("    \"pcl_sm2_cached_endpoint_b_total\": %.3f,\n", pcl_sm2_c_epb);
    printf("    \"pcl_sm2_online_endpoint_b_total\": %.3f,\n", pcl_sm2_o_epb);
    printf("    \"pcl_p256_cached_endpoint_b_total\": %.3f,\n", pcl_p256_c_epb);
    printf("    \"ratio_cached_epA_vs_zhang_auth\": %.3f,\n", sr_sm2_c.total.median / z_auth_tot);
    printf("    \"ratio_cached_epB_vs_zhang_auth_sed\": %.3f,\n", pcl_sm2_c_epb / z_sed_tot);
    printf("    \"ratio_online_epB_vs_zhang_auth_sed\": %.3f\n", pcl_sm2_o_epb / z_sed_tot);
    printf("  },\n");
    printf("  \"projected_zhang2026_table3_ms\": {\n");
    printf("    \"model_T_smec_ms\": %.4f, \"model_T_paec_ms\": %.4f,\n", z3_tm, z3_ta);
    printf("    \"zhang2026_auth_total_ms\": %.4f, \"zhang2026_auth_plus_sed_total_ms\": %.4f,\n", p_z_auth_tot, p_z_sed_tot);
    printf("    \"pcl_cached_total_ms\": %.4f, \"pcl_online_total_ms\": %.4f\n", p_pcl_c_tot, p_pcl_o_tot);
    printf("  }\n");
    printf("}\n");
    return 0;
}
