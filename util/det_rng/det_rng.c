/**
 * @file det_rng.c
 * @brief 确定性随机数生成器 —— C 实现
 *
 * 内部使用 xorshift256* PRNG，状态正好 256 位 = 32 字节，
 * 种子直接 memcpy 进状态数组，不做任何数学变换。
 * 通过 OQS_randombytes_custom_algorithm() 注入为 liboqs 全局 RNG。
 * 使用后通过 restore_default_rng() 恢复系统默认随机源。
 *
 * SPDX-License-Identifier: MIT
 */

#include "det_rng.h"

#include <string.h>

#include <oqs/oqs.h>

/* ================================================================
 * 内部状态
 *
 * 使用文件作用域静态变量保存 PRNG 状态和字节缓冲区。
 * 当前项目为单线程，不考虑线程安全。
 * ================================================================ */

/** 种子长度约定（ML-DSA 标准） */
#define DET_RNG_SEED_LEN 32

/** xorshift256* 状态（256 位 = 32 字节，种子直接放入） */
static uint64_t state_s[4];

/** 字节缓冲区：每次 xorshift256* 输出 8 字节 */
static uint8_t buf[8];

/** 缓冲区已消费字节计数器 */
static size_t buf_pos = 8; /* 初始化为 8 触发首次生成 */

/* ================================================================
 * xorshift256* PRNG
 *
 * 参考：Vigna, "Further scramblings of Marsaglia's xorshift generators"
 * ================================================================ */

/**
 * @brief xorshift256* 核心算法
 * @return 64 位伪随机数
 */
static inline uint64_t xorshift256_next(void)
{
    uint64_t t = state_s[1] << 11;
    state_s[2] ^= state_s[0];
    state_s[3] ^= state_s[1];
    state_s[1] ^= state_s[2];
    state_s[0] ^= state_s[3];
    state_s[2] ^= t;
    state_s[3] = (state_s[3] << 19) | (state_s[3] >> 45);
    return state_s[3];
}

/**
 * @brief 种子直接填入状态，不做任何数学变换
 *
 * 种子直接 memcpy 进 state_s[4]，一个字节都不改。
 * 不足 32 字节时补零。
 *
 * @param[in] seed     种子数据
 * @param[in] seed_len 种子长度
 */
static void seed_state(const uint8_t *seed, size_t seed_len)
{
    uint8_t padded[DET_RNG_SEED_LEN] = {0};
    size_t copy_len = seed_len < DET_RNG_SEED_LEN ? seed_len : DET_RNG_SEED_LEN;
    memcpy(padded, seed, copy_len);

    /* 种子直接填入状态，不做任何数学变换 */
    memcpy(&state_s[0], padded, 8);
    memcpy(&state_s[1], padded + 8, 8);
    memcpy(&state_s[2], padded + 16, 8);
    memcpy(&state_s[3], padded + 24, 8);

    /* 全零状态保护：xoshiro256 状态全零时会永远输出零 */
    if (state_s[0] == 0 && state_s[1] == 0 &&
        state_s[2] == 0 && state_s[3] == 0) {
        state_s[3] = 1; /* 最小改动：把最后一位置 1 */
    }

    /* 不预热、不混合、不哈希 —— 种子就是状态 */
    buf_pos = 8;
}

/* ================================================================
 * 自定义 RNG 回调函数
 *
 * 签名必须匹配 void (*)(uint8_t *, size_t)，与 OQS_randombytes 一致。
 * ================================================================ */

/**
 * @brief 确定性 RNG 回调 —— 由 liboqs 调用
 *
 * 从 xorshift256* PRNG 输出随机字节填充指定内存区域。
 *
 * @param[out] random_array 输出缓冲区
 * @param[in]  bytes_to_read 请求的字节数
 */
static void det_randombytes(uint8_t *random_array, size_t bytes_to_read)
{
    for (size_t i = 0; i < bytes_to_read; i++) {
        /* 缓冲区耗尽时重新生成 */
        if (buf_pos >= 8) {
            uint64_t r = xorshift256_next();
            memcpy(buf, &r, 8);
            buf_pos = 0;
        }
        random_array[i] = buf[buf_pos++];
    }
}

/* ================================================================
 * 公开接口
 * ================================================================ */

void set_deterministic_rng(const uint8_t *seed, size_t seed_len)
{
    /* 初始化 PRNG 状态 */
    seed_state(seed, seed_len);

    /* 注册为 liboqs 全局 RNG */
    OQS_randombytes_custom_algorithm(det_randombytes);
}

void restore_default_rng(void)
{
    OQS_randombytes_switch_algorithm(OQS_RAND_alg_system);
}
