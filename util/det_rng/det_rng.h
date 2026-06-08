/**
 * @file det_rng.h
 * @brief 确定性随机数生成器 —— 基于 liboqs 自定义 RNG 接口
 *
 * 提供确定性 RNG 的注册与恢复功能，用于密钥生成验证场景。
 * 使用 xorshift128+ 作为内部 PRNG，相同种子产生完全相同的随机数序列。
 * 种子约定为 32 字节（ML-DSA 标准种子长度），不足时补零。
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef DET_RNG_H
#define DET_RNG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 设置确定性 RNG
 *
 * 根据给定种子初始化内部 PRNG 状态，并通过 OQS_randombytes_custom_algorithm
 * 将其注册为 liboqs 的全局随机数生成器。
 *
 * 调用后，所有 liboqs 内部的随机数请求（密钥生成等）都会使用本确定性算法。
 *
 * @warning 此函数修改 liboqs 的全局 RNG，使用后务必调用 restore_default_rng()
 *          恢复默认 RNG，避免影响其他模块。
 *
 * @param[in] seed     种子数据指针（约定 32 字节，不足时高位补零）
 * @param[in] seed_len 种子长度
 */
void set_deterministic_rng(const uint8_t *seed, size_t seed_len);

/**
 * @brief 恢复 liboqs 默认 RNG
 *
 * 调用 OQS_randombytes_switch_algorithm("system")，恢复系统默认随机源。
 * 应在每次确定性 RNG 使用完毕后立即调用。
 */
void restore_default_rng(void);

#ifdef __cplusplus
}
#endif

#endif /* DET_RNG_H */
