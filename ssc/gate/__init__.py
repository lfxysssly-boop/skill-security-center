"""SSC 内嵌安全扫描引擎（原 Security Skill Gate）.

嵌入了安全门的扫描引擎代码（42 条威胁模式、AST 分析、供应链检查等）。
身份证数据（registry/）不随代码分发，每个用户在自己的数据目录中生成。

用法:
    from ssc.gate.security_scan import main as gate_main
    # 或通过 scanner.py 间接调用
"""

__version__ = "5.4.4-ssc"
