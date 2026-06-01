# pqc-verifier

抗量子签名算法正确性验证程序

基于 **ML-DSA（FIPS 204）** 标准，对 JSON 格式的签名测试向量进行正确性验证，输出 B 级（简要）和 C 级（详细）两级结果.

## 快速开始

```bash
pip install -r requirements.txt
```

如果 `liboqs-python` 需要编译原生库，请参考 [liboqs 官方文档](https://github.com/open-quantum-safe/liboqs)。

> `crsyspqc` 为可选依赖，需要商业授权的 `libcrsyspqc.so`；未安装时自动回退到 liboqs。

## 使用方法

### 验证单个文件

```bash
python main.py --file tests/data/single_case.json
```

### 批量验证文件夹

```bash
python main.py --dir tests/data --debug --engineer "张三"
```

### 命令行参数

| 参数 | 说明 |
|---|---|
| `--file <路径>` | 指定单个 JSON 文件 |
| `--dir <路径>` | 指定文件夹，处理所有 `.json` 文件 |
| `--debug` | 开启调试模式（输出中间值） |
| `--engineer <姓名>` | 检测认证工程师姓名 |
| `--config <路径>` | 配置文件路径（默认 `config.json`） |

## 输入格式

支持单用例和批量两种 JSON 格式（CCTCC 风格）：

```json
{
  "规范标识": "CCTCC-SIG-VER-V1.0",
  "算法标识": "ML-DSA-65",
  "公钥": "base64编码...",
  "消息": "十六进制字符串",
  "签名": "base64编码...",
  "预期有效": true
}
```

详细格式说明见需求文档第三章。

## 输出

- **B 级（简要）：** 直接打印到控制台
  - `通过`
  - `技术性不通过: LE_INIT_FAIL`
  - `预期不符（预期True实际False）`
- **C 级（详细）：** JSON 文件写入 `验证报告/` 目录
  - 每个用例独立文件：`{源文件名}_case_{组}_{用例}.json`
  - 含失败原因、耗时、中间值（调试模式）等

## 项目结构

```
├── main.py                  # 命令行入口
├── config.json              # 默认配置
├── requirements.txt         # 依赖
├── src/
│   ├── parser/              # 输入解析
│   │   └── input_parser.py  # JSON → TestCase
│   ├── adapter/             # 算法适配
│   │   ├── base.py          # SignatureAdapter 抽象类
│   │   ├── mldsa.py         # ML-DSA 适配器（双后端）
│   │   └── factory.py       # 适配器工厂
│   ├── engine/              # 验证引擎
│   │   └── verification_engine.py
│   ├── reporter/            # 报告生成
│   │   └── report_generator.py
│   ├── config/              # 配置与日志
│   │   └── config_manager.py
│   ├── exceptions.py        # 自定义异常
│   └── models.py            # 数据模型
└── tests/                   # 测试（127 个用例）
```

## 运行测试

```bash
# 需要 liboqs-python 和原生 liboqs 库
LD_LIBRARY_PATH=/path/to/liboqs/lib pytest tests/

# 全部 127 个测试
pytest tests/ -v
```

## 支持算法

| 标识 | 说明 |
|---|---|
| `ML-DSA-44` | 标准模式，NIST Level 2 |
| `ML-DSA-65` | 标准模式，NIST Level 3 |
| `ML-DSA-87` | 标准模式，NIST Level 5 |
| `ML-DSA-44-PREHASH` | 预哈希模式（需 crsyspqc 后端） |
| `ML-DSA-65-PREHASH` | 预哈希模式（需 crsyspqc 后端） |
| `ML-DSA-87-PREHASH` | 预哈希模式（需 crsyspqc 后端） |

## 技术栈

- **Python 3.9+**
- **liboqs-python**（回退后端）/ **crsyspqc**（优先后端，需商业授权）
- **pytest**（测试）

## 验证流程

```
JSON 文件 → InputParser → List[TestCase]
                              ↓
                 AdapterFactory.get_adapter(algorithm)
                              ↓
                 MLDSAAdapter.verify(test_case)
                              ↓
                 VerificationResult
                              ↓
                 VerificationEngine.run()
                              ↓
                 FinalConclusion
                              ↓
            ┌─────────────────┴─────────────────┐
            ↓                                     ↓
    ReportGenerator.generate_brief()    ReportGenerator.generate_detailed()
            ↓                                     ↓
      控制台输出                              JSON 报告文件
```
>>>>>>> c581459 (docs: 添加项目 README 使用说明)
