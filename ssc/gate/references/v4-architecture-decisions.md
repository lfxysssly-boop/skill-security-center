# v4.0 Architecture Decisions

## Module Design Choices

### function_extractor.py — Why AST + Regex (Not a Full Parser)

**Decision:** Use Python `ast.parse()` for Python files, regex for Shell/JS.

**Rationale:**
- `ast.parse()` is safe (no code execution), fast, and covers 90% of function/class/CLI patterns
- Full AST analysis (call graph, data flow) is overkill for "what does this skill do"
- Regex for Shell/JS is sufficient because skill scripts are typically simple (function definitions + main commands)
- A proper JS parser (acorn, babel) would add a dependency and complexity for marginal gain

**Trade-off:** Cannot trace dynamic calls (`url = get_url(); requests.post(url)`) or variable URLs. Only literal arguments are extracted. This is acceptable because the goal is "identify what tools/APIs are used", not "trace all data flow".

### consistency_checker.py — Why Keyword Matching (Not LLM)

**Decision:** Use keyword fuzzy matching (edit distance ≤ 2 + substring inclusion) instead of LLM semantic matching.

**Rationale:**
- LLM calls consume tokens — contradicts the "省 token" design goal
- Keyword matching is deterministic and auditable
- False negatives (unmatched claims) are acceptable — they trigger "需人工审查" which is honest
- False positives (noise) are addressed by the NOISE_PREFIXES filter

**Trade-off:** "支持批量下载论文PDF" won't match `batch_download()` directly. The keyword "download" will match, but "batch" might not if the function is named `fetch_articles()`. This is why "需人工审查" exists.

### update_checker.py — Why Git First, GitHub API Second

**Decision:** Check `git ls-remote --tags` before falling back to GitHub API.

**Rationale:**
- Works for ANY git-hosted skill (GitHub, GitLab, Gitea, self-hosted)
- No API token needed (git protocol is public for public repos)
- GitHub API has rate limits (60 req/hr unauthenticated)
- `git ls-remote` is fast and reliable

**Trade-off:** Only checks tags, not releases. Some repos use GitHub Releases without tags. The fallback handles this.

### audit-cron.py — Why Hermes Cron (Not System Crontab)

**Decision:** Use Hermes `cronjob` tool instead of system crontab.

**Rationale:**
- Hermes cron integrates with the agent's messaging system (auto-delivers to QQ)
- System crontab would require separate notification logic
- Hermes cron handles session management, model selection, and tool access

**Trade-off:** Depends on Hermes gateway being running. If gateway is down, cron jobs don't fire. This is acceptable for a monitoring system.

## Data Structure Design

### Identity Card JSON — Why These Specific Fields

**Three essential fields (三要素):**
- `source_url` — "where did this come from" → enables update checking
- `install_command` — "how to install" → enables reproducible installation
- `usage` — "how to use" → enables quick introduction without token consumption

**Functional fields:**
- `verified_functions` — actual capabilities extracted from code/docs → the "resume"
- `consistency` — claims vs reality verdict → trust assessment
- `is_prompt_only` — pure document skill detection → affects how other modules behave

**Why NOT include:** No `author`, no `license`, no `last_modified`. These are in SKILL.md frontmatter and don't need duplication in the identity card.

### Noise Prefix Filter — Why These 27 Prefixes

Selected based on analysis of 153 installed skills:
- `get_*`, `set_*` — accessor methods, not features
- `format_*`, `parse_*` — utility functions
- `read_*`, `write_*`, `load_*`, `save_*` — I/O wrappers
- `on_*` — event handlers
- `validate_*`, `check_*` — validation helpers
- `init_*` — initialization code
- `is_*`, `has_*`, `can_*` — predicate helpers
- `__*` — dunder methods

**NOT filtered:** Domain-specific names like `batch_download`, `analyze_contributions`, `scan_directory` — these have business semantics.
