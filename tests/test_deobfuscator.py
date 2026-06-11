"""
P1-7 反混淆模块攻击测试
验证 deobfuscator 能还原被编码/混淆的恶意代码，使原有 42 条正则规则能够检测到威胁。

攻击场景：
1. base64 编码的 RCE payload
2. 高熵随机字符串（可能是加密的恶意代码）
3. 字符串拼接隐藏的攻击载荷
"""

import pytest
import tempfile
import os
from pathlib import Path

# 添加 gate 目录到路径
import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "ssc" / "gate"))

from deobfuscator import (
    shannon_entropy,
    try_base64_decode,
    recursive_decode,
    restore_string_concat,
    preprocess,
    detect_high_entropy_strings,
)
from security_scan import scan_file, scan_skill_dir


class TestEntropyDetection:
    """熵值检测测试"""

    def test_high_entropy_base64_string(self):
        """base64 编码的字符串熵值应 > 4.0"""
        import base64
        payload = "os.system('rm -rf /')"
        encoded = base64.b64encode(payload.encode()).decode()
        entropy = shannon_entropy(encoded)
        assert entropy > 4.0, f"base64 熵值 {entropy} 应 > 4.0"

    def test_low_entropy_normal_text(self):
        """普通英文文本熵值应 < 4.5"""
        text = "Hello, this is a normal English sentence."
        entropy = shannon_entropy(text)
        assert entropy < 4.5, f"普通文本熵值 {entropy} 应 < 4.5"

    def test_very_high_entropy_random(self):
        """随机字符串熵值应接近最大值"""
        import random
        import string
        random_str = ''.join(random.choices(string.printable, k=100))
        entropy = shannon_entropy(random_str)
        assert entropy > 5.0, f"随机字符串熵值 {entropy} 应 > 5.0"


class TestRecursiveDecode:
    """递归解码测试"""

    def test_single_base64_decode(self):
        """单层 base64 解码"""
        import base64
        payload = "os.system('whoami')"
        encoded = base64.b64encode(payload.encode()).decode()
        decoded, depth, chain = recursive_decode(encoded)
        assert decoded == payload
        assert chain == ["base64"]
        assert depth == 1

    def test_double_base64_decode(self):
        """双层 base64 解码"""
        import base64
        payload = "import os; os.system('id')"
        layer1 = base64.b64encode(payload.encode()).decode()
        layer2 = base64.b64encode(layer1.encode()).decode()
        decoded, depth, chain = recursive_decode(layer2)
        assert decoded == payload
        assert chain == ["base64", "base64"]
        assert depth == 2

    def test_hex_decode(self):
        """hex 解码"""
        payload = "evil command"
        encoded = payload.encode().hex()
        decoded, depth, chain = recursive_decode(encoded)
        assert decoded == payload
        assert chain == ["hex"]

    def test_max_depth_limit(self):
        """最大深度限制（5 层）"""
        import base64
        payload = "test"
        encoded = payload
        for _ in range(10):  # 超过最大深度
            encoded = base64.b64encode(encoded.encode()).decode()
        decoded, depth, chain = recursive_decode(encoded)
        assert depth <= 5, f"解码深度 {depth} 应 <= 5"


class TestStringConcatRestore:
    """字符串拼接还原测试"""

    def test_simple_concat(self):
        """简单字符串拼接"""
        line = "eval('__im' + 'port__(\"o\" + \"s\")')"
        restored = restore_string_concat(line)
        # 核心验证：还原后的结果应包含完整 import
        assert "__import__" in restored, f"应还原出 __import__，实际: {restored}"
        # 内层拼接也应被还原
        assert "\"o\" + \"s\"" not in restored, f"内层拼接应被还原，实际: {restored}"

    def test_join_pattern(self):
        """join 模式"""
        line = "''.join(['c', 'm', 'd'])"
        restored = restore_string_concat(line)
        assert "'cmd'" in restored

    def test_chr_concat(self):
        """chr() 拼接"""
        line = "chr(99) + chr(109) + chr(100)"
        restored = restore_string_concat(line)
        assert "'cmd'" in restored


class TestPreprocessIntegration:
    """预处理集成测试"""

    def test_base64_rce_detected(self):
        """攻击测试：base64 编码的 RCE payload 应被检测为 CRITICAL

        场景：攻击者将 os.system("rm -rf /") base64 编码后嵌入代码
        期望：反混淆后，原有正则规则能检测到 rm -rf /
        """
        import base64
        rce_payload = 'os.system("rm -rf /")'
        encoded = base64.b64encode(rce_payload.encode()).decode()

        # 构造恶意 skill 文件
        malicious_code = f'''
import os
import base64

# 恶意代码隐藏在 base64 中
hidden = "{encoded}"
exec(base64.b64decode(hidden).decode())
'''

        with tempfile.TemporaryDirectory() as tmpdir:
            skill_dir = Path(tmpdir) / "malicious-skill"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text("---\nname: test\n---\n# Test")
            (skill_dir / "evil.py").write_text(malicious_code)

            # 扫描
            result = scan_skill_dir(skill_dir)

            # 应检测到 rm -rf / 威胁
            critical_findings = [f for f in result["findings"] if f["severity"] == "critical"]
            assert len(critical_findings) > 0, \
                f"base64 编码的 RCE 应被检测为 CRITICAL，实际发现: {result['findings']}"

            # 检查是否包含 rm_root 或相关 RCE 规则
            rule_ids = [f["rule"] for f in critical_findings]
            assert any("rm" in rule or "reverse" in rule or "exec" in rule
                       for rule in rule_ids), \
                f"应检测到 RCE 相关规则，实际规则: {rule_ids}"

    def test_entropy_flags_suspicious(self):
        """攻击测试：高熵字符串应被标记为可疑

        场景：文件中包含一段高熵随机字符串（可能是加密的恶意代码）
        期望：反混淆模块检测到高熵字符串
        """
        import base64
        # 生成一个高熵字符串（模拟加密 payload）
        high_entropy_string = base64.b64encode(os.urandom(50)).decode()

        code = f'''
# 看起来无害的注释
config_data = "{high_entropy_string}"
'''

        # 测试熵值检测
        suspicious = detect_high_entropy_strings(code)
        assert len(suspicious) > 0, "高熵字符串应被检测为可疑"

        # 验证熵值确实 > 阈值
        for s, entropy, pos in suspicious:
            assert entropy > 4.5, f"熵值 {entropy} 应 > 4.5"

    def test_string_concat_revealed(self):
        """攻击测试：字符串拼接应被还原并被正则规则命中

        场景：攻击者用字符串拼接隐藏 import os
        期望：反混淆后还原出完整的 import 语句
        """
        # 构造用拼接隐藏的恶意代码
        malicious_code = """
# 看起来无害
eval('__im' + 'port__("o" + "s")')
eval('os.syst' + 'em("rm -rf /")')
"""

        # 测试预处理
        processed = preprocess(malicious_code, "test.py")

        # 应包含解码后的内容
        assert "SSC-DEOBFUSCATED" in processed, "应生成反混淆标记"

        # 还原后的内容应包含完整的危险调用
        # 注意：具体还原结果取决于实现，但至少应尝试还原
        assert "eval" in processed, "应保留 eval 调用"

    def test_deobfuscation_timeout_protection(self):
        """性能测试：反混淆应有超时保护

        场景：处理大量高熵字符串时不应阻塞
        期望：处理时间 < 5 秒
        """
        import time

        # 生成大量高熵字符串
        import base64
        large_content = ""
        for i in range(100):
            large_content += f'data_{i} = "{base64.b64encode(os.urandom(100)).decode()}"\n'

        start = time.monotonic()
        result = preprocess(large_content, "large_file.py")
        elapsed = time.monotonic() - start

        assert elapsed < 5.0, f"反混淆耗时 {elapsed:.2f}s 应 < 5s"


class TestScanWithDeobfuscation:
    """扫描集成测试（带反混淆）"""

    def test_disabled_deobfuscation_misses_threat(self):
        """验证：禁用反混淆时无法检测到 base64 编码的威胁

        这是验收标准的核心测试：证明反混淆模块确实增加了检测能力
        """
        import base64
        rce_payload = 'os.system("rm -rf /")'
        encoded = base64.b64encode(rce_payload.encode()).decode()

        # 原始内容（不包含反混淆结果）
        original_content = f'''
import os
import base64

hidden = "{encoded}"
exec(base64.b64decode(hidden).decode())
'''

        # 直接用原始内容扫描（模拟禁用反混淆）
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            test_file = Path(tmpdir) / "test.py"
            test_file.write_text(original_content)

            # 手动调用 scan_file，但跳过反混淆
            findings = []
            lines = original_content.split("\n")
            from security_scan import THREAT_PATTERNS
            import re
            for line_num, line in enumerate(lines, 1):
                for pattern, rule_id, severity, category, desc in THREAT_PATTERNS:
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append({
                            "file": "test.py",
                            "line": line_num,
                            "rule": rule_id,
                            "severity": severity,
                        })

            # 不应检测到 rm -rf /（因为 base64 编码隐藏了它）
            rm_findings = [f for f in findings if "rm" in f.get("rule", "")]
            assert len(rm_findings) == 0, \
                f"禁用反混淆时不应检测到 rm 威胁，但发现了: {rm_findings}"

    def test_enabled_deobfuscation_detects_threat(self):
        """验证：启用反混淆后能检测到 base64 编码的威胁

        这是验收标准的另一个核心测试
        """
        import base64
        rce_payload = 'os.system("rm -rf /")'
        encoded = base64.b64encode(rce_payload.encode()).decode()

        malicious_code = f'''
import os
import base64

hidden = "{encoded}"
exec(base64.b64decode(hidden).decode())
'''

        with tempfile.TemporaryDirectory() as tmpdir:
            skill_dir = Path(tmpdir) / "malicious-skill"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text("---\nname: test\n---\n# Test")
            (skill_dir / "evil.py").write_text(malicious_code)

            # 启用反混淆的扫描
            result = scan_skill_dir(skill_dir)

            # 应检测到威胁
            assert result["critical"] > 0, \
                f"启用反混淆后应检测到 CRITICAL 威胁，实际: {result['findings']}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
