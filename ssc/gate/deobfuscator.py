"""
SSC 反混淆模块 — 恶意代码"拆壳"引擎
在正则规则匹配之前，先做一次预处理，还原被编码/混淆的恶意代码。

三层防御：
1. 熵值检测 — 发现 base64/加密的高熵字符串
2. 递归解码 — base64/base32/hex 多层解码（最大深度 5）
3. 字符串拼接还原 — 还原 "cm" + "d" 等拆分隐藏的攻击载荷

用法:
    from deobfuscator import preprocess
    decoded_content = preprocess(file_content, filename="skill.py")
"""

import re
import math
import base64
import binascii
import logging
from typing import Optional

logger = logging.getLogger("ssc.deobfuscator")

# ─── 配置 ──────────────────────────────────────────────────────

MAX_DECODE_DEPTH = 5          # 最大递归解码深度
ENTROPY_THRESHOLD = 4.0       # 香农熵阈值（base64 约 4.0-5.0，降低以捕获短字符串）
MIN_STRING_LENGTH = 20        # 最小检测长度
MAX_STRING_LENGTH = 10000     # 最大处理长度（防止巨型字符串阻塞）
DECODE_TIMEOUT_SEC = 5        # 单文件处理超时（秒）

# ─── 熵值检测 ──────────────────────────────────────────────────

def shannon_entropy(s: str) -> float:
    """计算字符串的香农熵（比特/字符）

    熵值参考：
    - 英文文本: ~4.0
    - base64 编码: ~4.5-5.0
    - 加密数据: ~5.0-8.0
    - 纯随机: ~8.0（对字节数据）
    """
    if not s:
        return 0.0

    # 统计字符频率
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1

    length = len(s)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)

    return entropy


def extract_string_literals(content: str) -> list:
    """从代码中提取所有字符串字面量

    支持：
    - 单引号: 'string'
    - 双引号: "string"
    - 三引号: '''string''' / \"\"\"string\"\"\"
    - f-string 中的字符串部分
    """
    strings = []

    # 三引号字符串（贪婪匹配，跨行）
    for match in re.finditer(r'"""(.*?)"""', content, re.DOTALL):
        strings.append((match.start(), match.group(1)))
    for match in re.finditer(r"'''(.*?)'''", content, re.DOTALL):
        strings.append((match.start(), match.group(1)))

    # 单行字符串（非贪婪，不跨行）
    for match in re.finditer(r'"([^"\\]*(?:\\.[^"\\]*)*)"', content):
        s = match.group(1)
        if len(s) >= MIN_STRING_LENGTH:
            strings.append((match.start(), s))
    for match in re.finditer(r"'([^'\\]*(?:\\.[^'\\]*)*)'", content):
        s = match.group(1)
        if len(s) >= MIN_STRING_LENGTH:
            strings.append((match.start(), s))

    return strings


def detect_high_entropy_strings(content: str) -> list:
    """检测高熵可疑字符串

    返回: [(原始字符串, 熵值, 位置), ...]
    """
    suspicious = []
    strings = extract_string_literals(content)

    for pos, s in strings:
        if len(s) < MIN_STRING_LENGTH or len(s) > MAX_STRING_LENGTH:
            continue

        entropy = shannon_entropy(s)
        if entropy >= ENTROPY_THRESHOLD:
            suspicious.append((s, entropy, pos))

    return suspicious


# ─── 递归解码 ──────────────────────────────────────────────────

def try_base64_decode(s: str) -> Optional[str]:
    """尝试 base64 解码，失败返回 None"""
    # 清理：只去除首尾空白和换行，不去除内部空格（内部空格说明不是 base64）
    cleaned = s.strip().replace('\n', '').replace('\r', '')

    # 如果包含空格，说明不是 base64
    if ' ' in cleaned:
        return None

    # 补齐 padding
    padding = len(cleaned) % 4
    if padding:
        cleaned += '=' * (4 - padding)

    try:
        decoded = base64.b64decode(cleaned, validate=True)
        # 只返回可打印内容
        result = decoded.decode('utf-8', errors='ignore')
        if result and all(c.isprintable() or c in '\n\r\t' for c in result):
            return result
    except Exception:
        pass
    return None


def try_base32_decode(s: str) -> Optional[str]:
    """尝试 base32 解码，失败返回 None"""
    cleaned = s.strip().replace('\n', '').replace('\r', '')

    # 如果包含空格，说明不是 base32
    if ' ' in cleaned:
        return None
    padding = len(cleaned) % 8
    if padding:
        cleaned += '=' * (8 - padding)

    try:
        decoded = base64.b32decode(cleaned, casefold=True)
        result = decoded.decode('utf-8', errors='ignore')
        if result and all(c.isprintable() or c in '\n\r\t' for c in result):
            return result
    except Exception:
        pass
    return None


def try_hex_decode(s: str) -> Optional[str]:
    """尝试 hex 解码，失败返回 None"""
    cleaned = s.strip().replace(' ', '').replace('\\x', '')

    # 必须是偶数长度且全为 hex 字符
    if len(cleaned) % 2 != 0:
        return None
    # 至少 8 个字符（4 字节）才尝试 hex 解码
    if len(cleaned) < 8:
        return None
    if not re.match(r'^[0-9a-fA-F]+$', cleaned):
        return None

    try:
        decoded = binascii.unhexlify(cleaned)
        result = decoded.decode('utf-8', errors='ignore')
        if result and all(c.isprintable() or c in '\n\r\t' for c in result):
            return result
    except Exception:
        pass
    return None


def recursive_decode(s: str, depth: int = 0) -> tuple:
    """递归尝试多种解码，直到无法继续或达到最大深度

    返回: (最终解码结果, 解码深度, 使用的编码类型列表)
    """
    if depth >= MAX_DECODE_DEPTH:
        return s, depth, []

    # 依次尝试 hex（最特定）、base32、base64
    for decode_func, encoding_name in [
        (try_hex_decode, "hex"),
        (try_base32_decode, "base32"),
        (try_base64_decode, "base64"),
    ]:
        decoded = decode_func(s)
        if decoded and decoded != s:
            # 递归尝试继续解码
            final, final_depth, chain = recursive_decode(decoded, depth + 1)
            return final, final_depth, [encoding_name] + chain

    return s, depth, []


# ─── 字符串拼接还原 ──────────────────────────────────────────────

# 模式 1: "str1" + "str2" + "str3"
STRING_CONCAT_PATTERN = re.compile(
    r'''(?:str\s*\(|eval\s*\(|exec\s*\(|__import__\s*\()?\s*'''
    r'''(['"])((?:(?!\1).)*)\1\s*\+\s*(['"])((?:(?!\3).)*)\3'''
    r'''(?:\s*\+\s*(['"])((?:(?!\5).)*)\5)*'''
)

# 模式 2: ''.join(['s', 't', 'r'])
JOIN_PATTERN = re.compile(
    r"""(['"])\1\.join\s*\(\s*\[(.*?)\]\s*\)""",
    re.DOTALL
)

# 模式 3: chr(111) + chr(115) 等
CHR_CONCAT_PATTERN = re.compile(
    r'''chr\s*\(\s*(\d+)\s*\)(?:\s*\+\s*chr\s*\(\s*(\d+)\s*\))*'''
)


def restore_string_concat(line: str) -> str:
    """还原字符串拼接

    输入:  eval('__im' + 'port__("o" + "s")')
    输出:  eval('__import__("os")')
    """
    result = line

    # 处理 "str1" + "str2" 模式
    def replace_concat(m):
        quote = m.group(1)
        parts = [m.group(2)]
        # 收集后续的 + "str" 部分
        rest = m.group(0)[m.end(2) + 1:]  # 从第一个字符串结束开始
        for sub in re.finditer(r'\+\s*([' + quote + r'])((?:(?!\1).)*)\1', rest):
            parts.append(sub.group(2))
        return quote + ''.join(parts) + quote

    # 更通用的拼接还原
    def concat_strings(s):
        # 匹配 "a" + "b" + "c" 模式
        pattern = re.compile(
            r"""(['"])((?:(?!\1).)*?)\1\s*(\+\s*(['"])((?:(?!\4).)*)\4)+"""
        )
        def replacer(m):
            full = m.group(0)
            # 提取所有字符串部分
            parts = []
            for sub in re.finditer(r"""(['"])((?:(?!\1).)*)\1""", full):
                parts.append(sub.group(2))
            quote = m.group(1)
            return quote + ''.join(parts) + quote
        return pattern.sub(replacer, s)

    # 迭代应用（最多 10 次），处理嵌套拼接如 '__im' + 'port__("o" + "s")'
    for _ in range(10):
        new_result = concat_strings(result)
        if new_result == result:
            break
        result = new_result

    # 处理 ''.join(['a', 'b', 'c']) 模式
    def replace_join(m):
        inner = m.group(2)
        parts = re.findall(r"""['"](.*?)['"]""", inner)
        return "'" + ''.join(parts) + "'"

    result = JOIN_PATTERN.sub(replace_join, result)

    # 处理 chr() 拼接
    def replace_chr_concat(m):
        full = m.group(0)
        codes = re.findall(r'chr\s*\(\s*(\d+)\s*\)', full)
        try:
            chars = ''.join(chr(int(c)) for c in codes)
            return "'" + chars + "'"
        except (ValueError, OverflowError):
            return full

    result = CHR_CONCAT_PATTERN.sub(replace_chr_concat, result)

    return result


# ─── 预处理主函数 ──────────────────────────────────────────────

def preprocess(content: str, filename: str = "<unknown>") -> str:
    """反混淆预处理主函数

    输入原始文件内容，返回附加了解码结果的内容。
    解码结果标记为 # [SSC-DEOBFUSCATED]，附加到原内容末尾。

    这样原有的 42 条正则规则无需修改，就能检测到被编码的恶意代码。
    """
    import time
    start_time = time.monotonic()

    deobfuscated_parts = []

    # ─── 第一层：高熵字符串检测 + 递归解码 ────────────────────────
    high_entropy = detect_high_entropy_strings(content)
    for original, entropy, pos in high_entropy:
        # 检查超时
        if time.monotonic() - start_time > DECODE_TIMEOUT_SEC:
            logger.warning(f"[WARN] 反混淆超时: {filename} (熵值解码阶段)")
            break

        decoded, depth, chain = recursive_decode(original)
        if chain:  # 成功解码了至少一层
            deobfuscated_parts.append(
                f"# [SSC-DEOBFUSCATED] entropy={entropy:.2f} "
                f"encoding={'→'.join(chain)} depth={depth}\n"
                f"# original_length={len(original)} decoded_length={len(decoded)}\n"
                f"{decoded}"
            )

    # ─── 第一层补充：直接尝试解码所有引号内的字符串（不管熵值） ─────
    # 这可以捕获熵值刚好在阈值边缘的 base64 字符串
    strings = extract_string_literals(content)
    for pos, s in strings:
        if len(s) < MIN_STRING_LENGTH or len(s) > MAX_STRING_LENGTH:
            continue

        # 跳过已经在高熵列表中处理过的
        if any(s == item[0] for item in high_entropy):
            continue

        # 检查超时
        if time.monotonic() - start_time > DECODE_TIMEOUT_SEC:
            logger.warning(f"[WARN] 反混淆超时: {filename} (直接解码阶段)")
            break

        # 尝试解码
        decoded, depth, chain = recursive_decode(s)
        if chain and len(decoded) > 5:  # 成功解码且结果有意义
            deobfuscated_parts.append(
                f"# [SSC-DEOBFUSCATED] direct_decode "
                f"encoding={'→'.join(chain)} depth={depth}\n"
                f"# original_length={len(s)} decoded_length={len(decoded)}\n"
                f"{decoded}"
            )

    # ─── 第二层：字符串拼接还原 ──────────────────────────────────
    lines = content.split('\n')
    for i, line in enumerate(lines):
        # 检查超时
        if time.monotonic() - start_time > DECODE_TIMEOUT_SEC:
            logger.warning(f"[WARN] 反混淆超时: {filename} (字符串拼接还原阶段)")
            break

        restored = restore_string_concat(line)
        if restored != line:
            deobfuscated_parts.append(
                f"# [SSC-DEOBFUSCATED] string_concat line={i+1}\n"
                f"{restored}"
            )

    # ─── 第三层：全文 base64 模式扫描 ────────────────────────────
    # 匹配看起来像 base64 的长字符串（即使不在引号内）
    b64_pattern = re.compile(r'[A-Za-z0-9+/]{40,}={0,2}')
    for match in b64_pattern.finditer(content):
        # 检查超时
        if time.monotonic() - start_time > DECODE_TIMEOUT_SEC:
            logger.warning(f"[WARN] 反混淆超时: {filename} (全文base64扫描阶段)")
            break

        candidate = match.group(0)
        # 跳过已经在引号内被处理过的
        if any(candidate in part for part in deobfuscated_parts):
            continue

        decoded, depth, chain = recursive_decode(candidate)
        if chain and len(decoded) > 5:  # 只保留有意义的解码结果
            deobfuscated_parts.append(
                f"# [SSC-DEOBFUSCATED] inline_b64 "
                f"encoding={'→'.join(chain)} depth={depth}\n"
                f"{decoded}"
            )

    # ─── 组装输出 ─────────────────────────────────────────────
    if not deobfuscated_parts:
        return content  # 没有需要解码的内容，直接返回原文

    # 原始内容 + 解码结果标记
    output = content + "\n\n# ═══ [SSC-DEOBFUSCATED CONTENT — AUTO-GENERATED] ═══\n"
    output += "\n".join(deobfuscated_parts)
    output += "\n# ═══ [END SSC-DEOBFUSCATED] ═══\n"

    elapsed = time.monotonic() - start_time
    if elapsed > 1.0:
        logger.info(f"[INFO] 反混淆完成: {filename} 耗时={elapsed:.2f}s "
                    f"解码段={len(deobfuscated_parts)}")

    return output


# ─── 独立运行入口 ──────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("用法: python3 deobfuscator.py <文件路径>")
        print("      echo 'base64string' | python3 deobfuscator.py -")
        sys.exit(1)

    if sys.argv[1] == "-":
        content = sys.stdin.read()
    else:
        with open(sys.argv[1], encoding="utf-8", errors="ignore") as f:
            content = f.read()

    result = preprocess(content, sys.argv[1])
    print(result)
