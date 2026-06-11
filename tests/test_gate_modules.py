"""P1: 5 core optional enhancement module unit tests."""

from __future__ import annotations
import json, os, sys, tempfile
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / 'ssc' / 'gate'))

@pytest.fixture
def skill_dir():
    with tempfile.TemporaryDirectory() as tmpdir:
        d = Path(tmpdir) / 'test-skill'
        d.mkdir()
        (d / 'SKILL.md').write_text('# Test\nA test.\n')
        yield d

@pytest.fixture
def py_skill_dir(skill_dir):
    (skill_dir / 'skill.py').write_text('import hashlib\nhashlib.sha256(b\'x\').hexdigest()\nimport subprocess\nsubprocess.call(\'echo\', shell=True)\nimport json\njson.load(open(\'/dev/null\'))\nimport os\nos.path.exists(\'.\')\nasync def fetch():\n    import aiohttp\n    pass\nimport logging\nlogging.info(\'hi\')\n')
    return skill_dir

@pytest.fixture
def sh_skill_dir(skill_dir):
    (skill_dir / 'run.sh').write_text('#!/bin/bash\neval "echo"\nrm -rf /tmp\n')
    return skill_dir

@pytest.fixture
def js_skill_dir(skill_dir):
    (skill_dir / 'index.js').write_text('eval("1")\nnew Function("return")\n')
    return skill_dir

@pytest.fixture
def empty_skill_dir(skill_dir):
    return skill_dir

@pytest.fixture
def binary_skill_dir(skill_dir):
    (skill_dir / 'binary.so').write_bytes(bytes([0x7f]) + b'ELF' + bytes(100))
    (skill_dir / 'suspicious.bin').write_bytes(bytes(10) + b'http://evil.com' + bytes(10))
    return skill_dir


class TestCodePatterns:
    def test_returns_dict(self, py_skill_dir):
        from code_patterns import recognize_patterns
        result = recognize_patterns(py_skill_dir)
        assert isinstance(result, dict)
        assert 'patterns' in result
        assert 'files_analyzed' in result

    def test_detects_file_readwrite(self, py_skill_dir):
        from code_patterns import recognize_patterns
        result = recognize_patterns(py_skill_dir)
        assert 'file_readwrite' in result['patterns']
        assert len(result['patterns']['file_readwrite']) > 0

    def test_detects_subprocess_call(self, py_skill_dir):
        from code_patterns import recognize_patterns
        result = recognize_patterns(py_skill_dir)
        assert 'subprocess_call' in result['patterns']

    def test_detects_async_io(self, py_skill_dir):
        from code_patterns import recognize_patterns
        result = recognize_patterns(py_skill_dir)
        assert 'async_io' in result['patterns']

    def test_detects_crypto_hash(self, py_skill_dir):
        from code_patterns import recognize_patterns
        result = recognize_patterns(py_skill_dir)
        assert 'crypto_hash' in result['patterns']

    def test_empty_dir(self, empty_skill_dir):
        from code_patterns import recognize_patterns
        result = recognize_patterns(empty_skill_dir)
        assert result['files_analyzed'] == 0

    def test_format_report(self, py_skill_dir):
        from code_patterns import recognize_patterns, format_pattern_report
        result = recognize_patterns(py_skill_dir)
        report = format_pattern_report(result, 'test')
        assert isinstance(report, str)


class TestBanditScanner:
    def test_returns_dict(self, py_skill_dir):
        from bandit_scanner import scan_with_bandit
        result = scan_with_bandit(py_skill_dir)
        assert isinstance(result, dict)
        assert 'available' in result

    def test_graceful_degradation(self, py_skill_dir, monkeypatch):
        import bandit_scanner
        monkeypatch.setattr(bandit_scanner, 'BANDIT_AVAILABLE', False)
        result = bandit_scanner.scan_with_bandit(py_skill_dir)
        assert result['available'] is False
        assert result['findings'] == []

    def test_empty_dir(self, empty_skill_dir):
        from bandit_scanner import scan_with_bandit
        result = scan_with_bandit(empty_skill_dir)
        assert result['files_scanned'] == 0

    def test_format_report(self, py_skill_dir):
        from bandit_scanner import scan_with_bandit, format_bandit_report
        result = scan_with_bandit(py_skill_dir)
        report = format_bandit_report(result, 'test')
        assert isinstance(report, str)

    def test_shell_file_skipped(self, sh_skill_dir):
        from bandit_scanner import scan_with_bandit
        result = scan_with_bandit(sh_skill_dir)
        assert result['files_scanned'] == 0


class TestTreeSitterScanner:
    def test_returns_dict(self, sh_skill_dir):
        from tree_sitter_scanner import scan_with_tree_sitter
        result = scan_with_tree_sitter(sh_skill_dir)
        assert isinstance(result, dict)
        assert 'available' in result

    def test_graceful_degradation(self, sh_skill_dir, monkeypatch):
        import tree_sitter_scanner
        monkeypatch.setattr(tree_sitter_scanner, 'TREE_SITTER_AVAILABLE', False)
        result = tree_sitter_scanner.scan_with_tree_sitter(sh_skill_dir)
        assert result['available'] is False

    def test_empty_dir(self, empty_skill_dir):
        from tree_sitter_scanner import scan_with_tree_sitter
        result = scan_with_tree_sitter(empty_skill_dir)
        assert isinstance(result, dict)

    def test_format_report(self, sh_skill_dir):
        from tree_sitter_scanner import scan_with_tree_sitter, format_tree_sitter_report
        result = scan_with_tree_sitter(sh_skill_dir)
        report = format_tree_sitter_report(result, 'test')
        assert isinstance(report, str)


class TestBinaryChecker:
    def test_identify_elf(self, binary_skill_dir):
        from binary_checker import identify_file_type
        result = identify_file_type(binary_skill_dir / 'binary.so')
        assert isinstance(result, dict)
        assert 'is_binary' in result
        assert 'file_type' in result

    def test_extract_strings(self, binary_skill_dir):
        from binary_checker import extract_strings
        strings = extract_strings(binary_skill_dir / 'suspicious.bin')
        assert isinstance(strings, list)

    def test_check_binary(self, binary_skill_dir):
        from binary_checker import check_binary
        result = check_binary(binary_skill_dir)
        assert isinstance(result, dict)
        assert 'results' in result
        assert 'binary_files' in result

    def test_empty_dir(self, empty_skill_dir):
        from binary_checker import check_binary
        result = check_binary(empty_skill_dir)
        assert result['binary_files'] == 0

    def test_no_binary(self, py_skill_dir):
        from binary_checker import check_binary
        result = check_binary(py_skill_dir)
        assert result['binary_files'] == 0

    def test_format_report(self, binary_skill_dir):
        from binary_checker import check_binary, format_binary_report
        result = check_binary(binary_skill_dir)
        report = format_binary_report(result, 'test')
        assert isinstance(report, str)


class TestCodeT5Analyzer:
    def test_is_available(self):
        from codet5_analyzer import is_available
        assert isinstance(is_available(), bool)

    def test_fallback_description(self):
        from codet5_analyzer import generate_description
        desc = generate_description(
            function_code='def read_file(p):\n    with open(p) as f:\n        return f.read()',
            function_name='read_file',
        )
        assert isinstance(desc, dict)
        assert 'description' in desc
        assert len(desc['description']) > 0

    def test_empty_input(self):
        from codet5_analyzer import generate_description
        desc = generate_description(function_code='', function_name='')
        assert isinstance(desc, dict)
        assert 'description' in desc

    def test_enrich_functions(self):
        from codet5_analyzer import enrich_functions
        funcs = [
            {'name': 'rc', 'code': 'def rc(p):\n    open(p)', 'line': 1},
            {'name': 'sr', 'code': 'def sr(u):\n    pass', 'line': 5},
        ]
        result = enrich_functions(funcs)
        assert isinstance(result, tuple)
        enriched, stats = result
        assert isinstance(enriched, list)
        assert len(enriched) == 2
        assert isinstance(stats, dict)
        assert 'total' in stats

    def test_heuristic_description(self):
        from codet5_analyzer import generate_description
        desc = generate_description(function_name='send_email')
        assert isinstance(desc, dict)
        assert len(desc.get('description', '')) > 0
