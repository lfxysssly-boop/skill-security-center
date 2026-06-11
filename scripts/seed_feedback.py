#!/usr/bin/env python3
"""模拟反馈数据生成器.

选取 10 个常用技能，对每个技能生成 5 条 relevant 和 2 条 irrelevant 反馈，
模拟真实用户行为，激活 Feedback Boost 自学习模块。

用法:
    python3 scripts/seed_feedback.py
    python3 scripts/seed_feedback.py --dry-run
    python3 scripts/seed_feedback.py --clear
"""

from __future__ import annotations

import os
import sys
import sqlite3
import random
import time
from pathlib import Path

# 添加项目根目录到路径
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from ssc.config import Config


# ── 模拟数据定义 ──────────────────────────────────────────────────────

# 10 个常用技能及其相关/不相关查询
SIMULATION_DATA = [
    {
        "skill": "python-patterns",
        "relevant_queries": [
            "Python 设计模式最佳实践",
            "Python 项目架构模式",
            "Python 代码规范和惯用写法",
            "Python 异步编程模式",
            "Python 依赖注入模式",
        ],
        "irrelevant_queries": [
            "JavaScript React 组件设计",
        ],
    },
    {
        "skill": "docker-patterns",
        "relevant_queries": [
            "Docker 容器化部署最佳实践",
            "Docker Compose 多服务编排",
            "Docker 镜像优化和多阶段构建",
            "Docker 网络配置和容器通信",
            "Docker 安全加固方案",
        ],
        "irrelevant_queries": [
            "Python 数据分析库使用",
        ],
    },
    {
        "skill": "fastapi-patterns",
        "relevant_queries": [
            "FastAPI 异步 API 开发",
            "FastAPI 依赖注入和中间件",
            "FastAPI Pydantic 模型验证",
            "FastAPI OpenAPI 文档生成",
            "FastAPI 测试和部署",
        ],
        "irrelevant_queries": [
            "React 状态管理方案",
        ],
    },
    {
        "skill": "postgres-patterns",
        "relevant_queries": [
            "PostgreSQL 查询优化和索引",
            "PostgreSQL 数据库架构设计",
            "PostgreSQL 事务和并发控制",
            "PostgreSQL 分区表和性能调优",
            "PostgreSQL 备份和恢复策略",
        ],
        "irrelevant_queries": [
            "Python 机器学习模型训练",
        ],
    },
    {
        "skill": "react-patterns",
        "relevant_queries": [
            "React 组件设计模式",
            "React Hooks 最佳实践",
            "React 状态管理方案选择",
            "React 性能优化技巧",
            "React 服务端渲染方案",
        ],
        "irrelevant_queries": [
            "Go 语言并发编程",
        ],
    },
    {
        "skill": "git-workflow",
        "relevant_queries": [
            "Git 分支策略和工作流",
            "Git 合并冲突解决",
            "Git rebase 和 squash 使用",
            "Git 提交规范和 changelog",
            "Git hooks 自动化工作流",
        ],
        "irrelevant_queries": [
            "Python Web 爬虫开发",
        ],
    },
    {
        "skill": "django-patterns",
        "relevant_queries": [
            "Django ORM 查询优化",
            "Django REST Framework API 设计",
            "Django 中间件和信号",
            "Django 缓存策略",
            "Django 部署和安全配置",
        ],
        "irrelevant_queries": [
            "Rust 系统编程",
        ],
    },
    {
        "skill": "typescript-patterns",
        "relevant_queries": [
            "TypeScript 类型系统高级用法",
            "TypeScript 泛型和条件类型",
            "TypeScript 装饰器和元编程",
            "TypeScript 模块系统和路径映射",
            "TypeScript 与 JavaScript 互操作",
        ],
        "irrelevant_queries": [
            "Python Django 模型设计",
        ],
    },
    {
        "skill": "kubernetes-patterns",
        "relevant_queries": [
            "Kubernetes 部署和扩缩容",
            "Kubernetes 服务发现和负载均衡",
            "Kubernetes 配置管理和密钥",
            "Kubernetes 持久化存储",
            "Kubernetes 网络策略和安全",
        ],
        "irrelevant_queries": [
            "Python 数据可视化",
        ],
    },
    {
        "skill": "redis-patterns",
        "relevant_queries": [
            "Redis 缓存策略和失效机制",
            "Redis 分布式锁实现",
            "Redis 消息队列和 Pub/Sub",
            "Redis 数据结构和命令优化",
            "Redis 集群和高可用",
        ],
        "irrelevant_queries": [
            "Python 异步框架对比",
        ],
    },
]


def get_db_connection(config: Config) -> sqlite3.Connection:
    """获取数据库连接."""
    db_path = config.data_dir / config.db_name
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def ensure_feedback_table(conn: sqlite3.Connection) -> None:
    """确保 feedback 表存在."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS feedback (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            skill_name  TEXT NOT NULL,
            query_text  TEXT NOT NULL,
            verdict     TEXT NOT NULL CHECK (verdict IN ('relevant', 'irrelevant')),
            source      TEXT DEFAULT 'cli',
            created_at  REAL NOT NULL
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_feedback_skill
        ON feedback(skill_name, verdict)
    """)
    conn.commit()


def clear_feedback(conn: sqlite3.Connection) -> int:
    """清除所有 seed 反馈数据."""
    cursor = conn.execute("DELETE FROM feedback WHERE source = 'cli'")
    conn.commit()
    return cursor.rowcount


def seed_feedback(conn: sqlite3.Connection, dry_run: bool = False) -> int:
    """生成模拟反馈数据."""
    count = 0
    now = time.time()

    for entry in SIMULATION_DATA:
        skill = entry["skill"]

        # 生成 relevant 反馈
        for i, query in enumerate(entry["relevant_queries"]):
            created_at = now - (5 - i) * 86400  # 分散在过去 7 天
            if dry_run:
                print(f"  [DRY] {skill} + '{query}' → relevant")
            else:
                conn.execute(
                    "INSERT INTO feedback (skill_name, query_text, verdict, source, created_at) "
                    "VALUES (?, ?, 'relevant', 'cli', ?)",
                    (skill, query, created_at),
                )
            count += 1

        # 生成 irrelevant 反馈
        for i, query in enumerate(entry["irrelevant_queries"]):
            created_at = now - (2 - i) * 86400
            if dry_run:
                print(f"  [DRY] {skill} + '{query}' → irrelevant")
            else:
                conn.execute(
                    "INSERT INTO feedback (skill_name, query_text, verdict, source, created_at) "
                    "VALUES (?, ?, 'irrelevant', 'cli', ?)",
                    (skill, query, created_at),
                )
            count += 1

    if not dry_run:
        conn.commit()

    return count


def print_feedback_stats(conn: sqlite3.Connection) -> None:
    """打印反馈统计."""
    print("\n📊 反馈数据统计:")
    print("-" * 60)

    rows = conn.execute("""
        SELECT skill_name,
               SUM(CASE WHEN verdict = 'relevant' THEN 1 ELSE 0 END) as relevant,
               SUM(CASE WHEN verdict = 'irrelevant' THEN 1 ELSE 0 END) as irrelevant,
               COUNT(*) as total
        FROM feedback
        WHERE source = 'cli'
        GROUP BY skill_name
        ORDER BY relevant DESC
    """).fetchall()

    print(f"{'Skill':<25} {'Relevant':>8} {'Irrelevant':>10} {'Total':>6} {'Rel%':>6}")
    print("-" * 60)

    total_rel = 0
    total_irrel = 0
    for row in rows:
        skill, rel, irrel, total = row
        pct = (rel / total * 100) if total > 0 else 0
        print(f"{skill:<25} {rel:>8} {irrel:>10} {total:>6} {pct:>5.1f}%")
        total_rel += rel
        total_irrel += irrel

    print("-" * 60)
    total_all = total_rel + total_irrel
    pct = (total_rel / total_all * 100) if total_all > 0 else 0
    print(f"{'合计':<25} {total_rel:>8} {total_irrel:>10} {total_all:>6} {pct:>5.1f}%")

    # 检查 boost 条件
    print("\n🎯 Boost 资格检查 (relevant ≥ 3 且 irrelevant < 20%):")
    print("-" * 60)
    eligible = 0
    for row in rows:
        skill, rel, irrel, total = row
        irrel_pct = (irrel / total * 100) if total > 0 else 0
        status = "✅ BOOST" if (rel >= 3 and irrel_pct < 20) else "❌ 未达标"
        if "BOOST" in status:
            eligible += 1
        print(f"  {skill:<25} {status}")
    print(f"\n  共 {eligible}/{len(rows)} 个技能获得 Boost 资格")


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="模拟反馈数据生成器")
    parser.add_argument("--dry-run", action="store_true", help="只打印不写入")
    parser.add_argument("--clear", action="store_true", help="清除所有 seed 反馈")
    args = parser.parse_args()

    config = Config()
    conn = get_db_connection(config)
    ensure_feedback_table(conn)

    if args.clear:
        count = clear_feedback(conn)
        print(f"✅ 已清除 {count} 条 seed 反馈")
        conn.close()
        return

    print("🌱 模拟反馈数据生成器")
    print("=" * 60)

    # 检查现有数据
    existing = conn.execute(
        "SELECT COUNT(*) FROM feedback WHERE source = 'cli'"
    ).fetchone()[0]
    if existing > 0:
        print(f"⚠️  已存在 {existing} 条 seed 反馈，先清除...")
        clear_feedback(conn)

    # 生成数据
    print(f"📝 生成反馈数据 ({'DRY RUN' if args.dry_run else 'LIVE'})...")
    count = seed_feedback(conn, dry_run=args.dry_run)
    print(f"\n✅ 生成 {count} 条反馈")

    # 打印统计
    if not args.dry_run:
        print_feedback_stats(conn)

    conn.close()

    if not args.dry_run:
        print("\n💡 下一步: 运行 python3 -m ssc route 'Python 设计模式' 查看 Boost 效果")


if __name__ == "__main__":
    main()
