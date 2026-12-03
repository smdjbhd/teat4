/*
 * gmssl_shim.c —— 电子公文系统密码服务底座
 * 把 GmSSL 3.1.1 的 C 接口收敛成一组"只认裸字节"的扁平函数，供 Python ctypes 调用。
 * 设计要点：
 *   - 对外只收发定长的 32/64 字节密钥，DER 编码在库内部完成，Python 侧不碰私有结构体；
 *   - 任何错误都返回 -1，调用方必须检查返回值；
 *   - 不在任何位置打印或落盘私钥。
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <gmssl/sm2.h>
#include <gmssl/sm3.h>
#include <gmssl/sm4.h>
#include <gmssl/rand.h>

#define EDOC_OK   0
#define EDOC_ERR -1

/* ---------- SM2 ---------- */

/* 生成密钥对：priv=32 字节私钥，pub=64 字节未压缩公钥(X||Y) */
int edoc_sm2_keygen(uint8_t *priv, uint8_t *pub)
{
	SM2_KEY key;

	if (!priv || !pub) {
		return EDOC_ERR;
	}
	if (sm2_key_generate(&key) != 1) {
		return EDOC_ERR;
	}
	memcpy(priv, key.private_key, 32);
	memcpy(pub, key.public_key.x, 32);
	memcpy(pub + 32, key.public_key.y, 32);
	memset(&key, 0, sizeof(key));
	return EDOC_OK;
}

static int edoc_load_private(const uint8_t *priv, SM2_KEY *key)
{
	memset(key, 0, sizeof(*key));
	if (sm2_key_set_private_key(key, priv) != 1) {
		return EDOC_ERR;
	}
	return EDOC_OK;
}

static int edoc_load_public(const uint8_t *pub, SM2_KEY *key)
{
	SM2_POINT point;

	memset(key, 0, sizeof(*key));
	memcpy(point.x, pub, 32);
	memcpy(point.y, pub + 32, 32);
	if (sm2_key_set_public_key(key, &point) != 1) {
		return EDOC_ERR;
	}
	return EDOC_OK;
}

/* SM2 签名：dgst 为 32 字节摘要，sig 为 DER 编码输出（<=72 字节） */
int edoc_sm2_sign(const uint8_t *priv, const uint8_t *dgst, uint8_t *sig, size_t *siglen)
{
	SM2_KEY key;
	int ret = EDOC_ERR;

	if (!priv || !dgst || !sig || !siglen || *siglen < SM2_signature_max_size) {
		return EDOC_ERR;
	}
	if (edoc_load_private(priv, &key) != EDOC_OK) {
		return EDOC_ERR;
	}
	if (sm2_sign(&key, dgst, sig, siglen) == 1) {
		ret = EDOC_OK;
	}
	memset(&key, 0, sizeof(key));
	return ret;
}

/* SM2 验签：通过 1，不通过 0；GmSSL 内部报错也一律按"不通过"处理 */
int edoc_sm2_verify(const uint8_t *pub, const uint8_t *dgst, const uint8_t *sig, size_t siglen)
{
	SM2_KEY key;
	int ret;

	if (!pub || !dgst || !sig) {
		return EDOC_ERR;
	}
	if (edoc_load_public(pub, &key) != EDOC_OK) {
		return EDOC_ERR;
	}
	ret = sm2_verify(&key, dgst, sig, siglen);
	memset(&key, 0, sizeof(key));
	return ret == 1 ? 1 : 0;
}

/* SM2 加密：out 为 DER 编码密文，调用方给出容量 */
int edoc_sm2_encrypt(const uint8_t *pub, const uint8_t *in, size_t inlen,
                     uint8_t *out, size_t *outlen)
{
	SM2_KEY key;
	int ret = EDOC_ERR;

	if (!pub || !in || !out || !outlen) {
		return EDOC_ERR;
	}
	if (edoc_load_public(pub, &key) != EDOC_OK) {
		return EDOC_ERR;
	}
	if (sm2_encrypt(&key, in, inlen, out, outlen) == 1) {
		ret = EDOC_OK;
	}
	memset(&key, 0, sizeof(key));
	return ret;
}

/* SM2 解密 */
int edoc_sm2_decrypt(const uint8_t *priv, const uint8_t *in, size_t inlen,
                     uint8_t *out, size_t *outlen)
{
	SM2_KEY key;
	int ret = EDOC_ERR;

	if (!priv || !in || !out || !outlen) {
		return EDOC_ERR;
	}
	if (edoc_load_private(priv, &key) != EDOC_OK) {
		return EDOC_ERR;
	}
	if (sm2_decrypt(&key, in, inlen, out, outlen) == 1) {
		ret = EDOC_OK;
	}
	memset(&key, 0, sizeof(key));
	return ret;
}

/* ---------- SM3 ---------- */

void edoc_sm3(const uint8_t *in, size_t inlen, uint8_t dgst[32])
{
	sm3_digest(in, inlen, dgst);
}

void edoc_sm3_hmac(const uint8_t *key, size_t keylen, const uint8_t *in, size_t inlen,
                   uint8_t mac[32])
{
	sm3_hmac(key, keylen, in, inlen, mac);
}

/* ---------- SM4 ---------- */

/* SM4-CBC + PKCS#7 填充加密，out 容量须 >= (inlen/16+1)*16 */
int edoc_sm4_cbc_encrypt(const uint8_t rawkey[16], const uint8_t iv[16],
                         const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
	SM4_KEY key;

	if (!rawkey || !iv || !in || !out || !outlen) {
		return EDOC_ERR;
	}
	memset(&key, 0, sizeof(key));
	sm4_set_encrypt_key(&key, rawkey);
	if (sm4_cbc_padding_encrypt(&key, iv, in, inlen, out, outlen) != 1) {
		memset(&key, 0, sizeof(key));
		return EDOC_ERR;
	}
	memset(&key, 0, sizeof(key));
	return EDOC_OK;
}

/* SM4-CBC + PKCS#7 填充解密 */
int edoc_sm4_cbc_decrypt(const uint8_t rawkey[16], const uint8_t iv[16],
                         const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
	SM4_KEY key;

	if (!rawkey || !iv || !in || !out || !outlen) {
		return EDOC_ERR;
	}
	memset(&key, 0, sizeof(key));
	sm4_set_decrypt_key(&key, rawkey);
	if (sm4_cbc_padding_decrypt(&key, iv, in, inlen, out, outlen) != 1) {
		memset(&key, 0, sizeof(key));
		return EDOC_ERR;
	}
	memset(&key, 0, sizeof(key));
	return EDOC_OK;
}

/* ---------- 随机数 ---------- */

int edoc_rand(uint8_t *buf, size_t len)
{
	if (!buf) {
		return EDOC_ERR;
	}
	return rand_bytes(buf, len) == 1 ? EDOC_OK : EDOC_ERR;
}