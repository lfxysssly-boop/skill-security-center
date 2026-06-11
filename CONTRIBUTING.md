# 贡献指南

感谢你对 SSC 项目的关注！

## 提交 Issue

- 使用 Bug Report 或 Feature Request 模板
- 描述复现步骤或使用场景
- 包含操作系统、Python 版本、SSC 版本

## 提交 Pull Request

1. Fork 本仓库
2. 创建特性分支：`git checkout -b feature/your-feature`
3. 确保所有测试通过：`python3 -m pytest tests/ -v`
4. 代码风格：遵循 PEP 8
5. 提交信息：使用中文描述做了什么
6. 推送并创建 PR

## 开发环境

```bash
# 克隆仓库
git clone https://github.com/ssc-project/skill-security-center.git
cd skill-security-center

# 运行测试（零依赖）
python3 -m pytest tests/ -v

# 启动 Web 界面
python3 -m ssc web
```

## 代码规范

- 零外部依赖（纯标准库）
- 类型注解（Python 3.10+ 语法）
- 每个公开函数/方法必须有 docstring
- 测试覆盖率 > 80%

## 许可证

贡献的代码将在 MIT 许可证下发布。
