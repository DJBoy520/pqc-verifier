# 确定性 RNG 工具 —— Deterministic Random Number Generator

## 为什么需要这个工具

ML-DSA（FIPS 204）密钥生成默认使用系统随机源，每次生成的密钥对都不同。
但在**密钥生成验证**场景中，需要：

- 根据固定的种子（seed）重现完全相同的密钥对
- 与预期公钥/私钥比对，确认实现是否与标准一致
- 确保测试结果可复现、可审计

本工具通过 liboqs 提供的 `OQS_randombytes_custom_algorithm` 接口，注入一个
确定性 PRNG（xorshift256\*），让 liboqs 内部的密钥生成完全由种子控制。

---

## 项目结构

```
util/det_rng/
├── det_rng.h           # C 头文件（公开接口声明）
├── det_rng.c           # C 实现（xorshift256* PRNG + 注册/恢复）
├── libdet_rng.so       # 编译产物（动态共享库）
└── __init__.py         # Python 封装（ctypes 调用 + 上下文管理器）
```

---

## 编译步骤

### 依赖

- liboqs 开发库（含头文件和 `.so` 文件）
- GCC（或兼容 C99 的 C 编译器）

### 编译命令

```bash
cd util/det_rng
gcc -shared -fPIC \
    -I/usr/local/include \
    -L/usr/local/lib \
    det_rng.c -loqs \
    -o libdet_rng.so
```

> **注意：** `-I` 和 `-L` 路径需要根据实际 liboqs 安装位置调整。
> 如果 liboqs 安装在非标准路径（如 `~/oqs/`），改为：
> ```
> -I/home/user/oqs/include -L/home/user/oqs/lib
> ```

编译产物为 `libdet_rng.so`，供 Python 通过 ctypes 加载。

---

## Python 接口

### 快速入门

```python
from util.det_rng import set_deterministic_rng, restore_default_rng

# 设置确定性 RNG
seed = bytes.fromhex("ab" * 32)  # 32 字节种子
set_deterministic_rng(seed)

# 在此范围内的所有 liboqs 操作都是确定性的
sig = oqs.Signature("ML-DSA-65")
public_key = sig.generate_keypair()  # 由 seed 完全决定
sig.free()

# 使用完毕后必须恢复默认 RNG
restore_default_rng()
```

### 推荐用法：上下文管理器（自动恢复）

```python
from util.det_rng import DeterministicRNGContext

seed = bytes.fromhex("cd" * 32)  # 32 字节种子

with DeterministicRNGContext(seed):
    sig = oqs.Signature("ML-DSA-65")
    public_key = sig.generate_keypair()  # 确定性密钥
    private_key = sig.export_secret_key()
    sig.free()
# 退出 with 块后自动恢复默认 RNG
```

即使上下文中抛出异常，退出时也会自动恢复默认 RNG。

### 在适配器中的集成方式

`MLDSAKeyGenAdapter` 在 `generate()` 方法内部使用了 `DeterministicRNGContext`：

```python
def generate(self, test_case, debug=False):
    with DeterministicRNGContext(test_case.seed):
        sig = oqs.Signature(self._liboqs_alg)
        public_key = sig.generate_keypair()
        private_key = sig.export_secret_key()
        sig.free()
    # with 块退出后自动恢复
    return KeyGenResult(...)
```

使用者无需手动管理 RNG 状态，传入 `KeyGenTestCase` 即可。

---

## 种子规范

| 属性 | 值 |
|---|---|
| 种子长度 | 32 字节（256 位），ML-DSA 标准 |
| 不足处理 | 高位补零至 32 字节 |
| 全零种子 | 自动保护：将 `state_s[3]` 置为 1，避免 PRNG 卡死 |

种子直接作为 xorshift256\* 的内部状态，不做任何数学变换。

---

## 注意事项

### ⚠️ 必须恢复默认 RNG

liboqs 的 RNG 是**全局状态**。一旦调用 `set_deterministic_rng`，**所有**
后续 liboqs 操作（包括同一进程中其他模块的密钥生成）都会使用确定性 RNG，
直到显式恢复。

**错误示例：**

```python
set_deterministic_rng(seed)
# ... 密钥生成验证 ...
# 忘记 restore_default_rng()

# 下面的操作也会用确定性 RNG，但这不是期望的！
sig = oqs.Signature("ML-DSA-65")
pk = sig.generate_keypair()  # 居然每次都一样！
```

**正确做法：**

```python
# 方式一：手动配对
set_deterministic_rng(seed)
try:
    # ... 确定性操作 ...
    pass
finally:
    restore_default_rng()

# 方式二：上下文管理器（推荐）
with DeterministicRNGContext(seed):
    # ... 确定性操作 ...
    pass  # 自动恢复
```

### 线程安全

当前实现使用文件作用域静态变量保存 PRNG 状态，**非线程安全**。
本项目为单线程执行，不存在竞态问题。如需多线程支持，需改用 TLS（线程本地存储）。

### 确定性 ≠ 安全

本工具用于**测试和验证**，不应用于生产环境的密钥生成。
xorshift256\* 是快速的非加密 PRNG，不适合密码学安全场景。

---

## 内部实现摘要

```
种子 (32 bytes)
    │ 直接 memcpy
    ▼
xorshift256* 状态 (4 × uint64_t = 256 bit)
    │ 每次调用输出 8 字节
    ▼
字节缓冲区 (8 bytes)
    │ 逐字节供给
    ▼
det_randombytes() ← OQS_randombytes_custom_algorithm 注册的回调
    │
    ▼
liboqs 内部随机数请求（密钥生成等）
```

### 关键技术点

| 技术 | 说明 |
|---|---|
| `OQS_randombytes_custom_algorithm` | liboqs 官方提供的自定义 RNG 注入接口 |
| `OQS_randombytes_switch_algorithm` | 恢复系统默认 RNG |
| `ctypes` | Python 调用 C 共享库的桥梁 |
| 上下文管理器 | 自动配对设置/恢复，防止遗漏 |

---

## 相关文件

| 文件 | 说明 |
|---|---|
| `util/det_rng/det_rng.h` | C 头文件 |
| `util/det_rng/det_rng.c` | C 实现 |
| `util/det_rng/__init__.py` | Python 封装 |
| `src/adapter/mldsa_keygen.py` | 密钥生成适配器（集成确定性 RNG） |
| `src/engine/keygen_engine.py` | 密钥生成验证引擎 |
| `tests/test_det_rng.py` | 单元测试（11 个用例） |
| `tests/vectors/keygen_valid_cases.json` | 密钥生成测试向量 |

---

## 参考资料

- [liboqs 官方文档 — Random Number Generation](https://openquantumsafe.org/liboqs/api/doxygen/rand_8h.html)
- [FIPS 204: ML-DSA 标准](https://csrc.nist.gov/pubs/fips/204/final)
- [xorshift\* / xoshiro 算法](https://prng.di.unimi.it/)
