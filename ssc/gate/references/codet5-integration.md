# CodeT5 功能描述生成器集成记录

## 当前状态（v5.4.3）

**微调模型已就绪：** `stmnk/codet5-small-code-summarization-python`（231MB，134 条权重）

- 路径：`~/.hermes/models/stmnk--codet5-small-code-summarization-python/`
- Tokenizer：BPE（vocab.json + merges.txt），非 sentencepiece
- 加载时间：<1 秒
- 效果：4/4 测试全部正确输出功能描述，质量过滤器全部通过

**效果对比：**

| 模型 | 输入 `def delete_file(path): os.remove(path)` | 来源 |
|------|------------------------------------------------|------|
| codet5p-220m (基础预训练) | `from django.conf import settings...` | ❌ 代码续写 |
| stmnk fine-tuned | `Delete the file from the directory.` | ✅ 功能描述 |

## 三级 Fallback 链

1. **Docstring 优先**（长度 > 15 字符 → 直接使用）
2. **CodeT5 微调模型生成**（经质量过滤器验证，排除代码续写输出）
3. **Fallback**（函数名拆解 + 17 条代码关键词检测映射）

## 模型下载方法

**唯一可靠方式：Windows PowerShell + Clash Verge 代理**

```bash
# Windows 端下载
powershell.exe -Command "
\$env:HTTPS_PROXY = 'http://localhost:PORT'
\$base = 'https://huggingface.co/stmnk/codet5-small-code-summarization-python/resolve/main'
\$files = @('config.json', 'pytorch_model.bin', 'special_tokens_map.json', 'tokenizer_config.json', 'added_tokens.json', 'vocab.json', 'merges.txt')
foreach (\$f in \$files) {
    Invoke-WebRequest -Uri \"\$base/\$f\" -OutFile \"C:\Temp\codet5-model\\\$f\" -TimeoutSec 120 -UseBasicParsing
}
"

# 复制到 WSL
mkdir -p ~/.hermes/models/stmnk--codet5-small-code-summarization-python/
cp /path/to/codet5-model/* ~/.hermes/models/stmnk--codet5-small-code-summarization-python/
```

**已确认不可用的方式：**
- WSL 直连 huggingface.co → Connection reset
- WSL + hf-mirror.com → 偶尔小文件成功，大文件 403
- WSL `huggingface_hub` 库 → Connection reset

## CANDIDATE_MODELS 配置

```python
# ✅ 正确：本地路径，/ 替换为 --
CANDIDATE_MODELS = [
    os.path.join(MODEL_DIR, "stmnk--codet5-small-code-summarization-python"),
    os.path.join(MODEL_DIR, "SEBIS--code_trans_t5_base_source_code_summarization_python"),
    os.path.join(MODEL_DIR, "Salesforce--codet5p-220m-fixed"),  # fallback
    os.path.join(MODEL_DIR, "Salesforce--codet5-simple"),       # fallback
]

# ❌ 错误：HF Hub 名，离线时 from_pretrained() 会尝试联网下载
CANDIDATE_MODELS = [
    "stmnk/codet5-small-code-summarization-python",  # 会失败！
]
```

## Tokenizer 兼容性（transformers 5.9.0）

旧格式 `special_tokens_map.json`（含 `"__type": "AddedToken"` 展开对象）会触发 `TypeError`。

**修复：** 极简字符串格式：
```json
// special_tokens_map.json
{"bos_token": "<s>", "eos_token": "</s>", "unk_token": "<unk>", "pad_token": "<pad>", "mask_token": "<mask>"}
// tokenizer_config.json
{"model_max_length": 512}
```

stmnk 微调模型的原始 tokenizer 文件格式正确，无需修改。

## 质量过滤器

`_is_good_output()` 过滤代码续写输出：
- 长度 < 5 字符或 > 200 字符 → 拒绝
- `def ` / `class ` / `import ` / `#include` → 拒绝（代码特征）
- 连续非 ASCII > 20 字符 → 拒绝（乱码）
- 括号不匹配 → 拒绝

## sentence-transformers 语义编码

独立于 CodeT5，用于功能声称 vs 代码的语义匹配：
- 模型：all-MiniLM-L6-v2（384 维，~80MB）
- 路径：`~/.hermes/models/all-MiniLM-L6-v2/`
- 加载时间：<1 秒
- 用途：`match_claims_with_functions()` — SKILL.md 声称 vs 函数语义匹配
