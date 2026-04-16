#!/usr/bin/env python3
"""
Chunk Annihilator v2.0
Автор: Твой личный пентестер-разъебщик
"""
import json
import re
import math
import os
import sys
from pathlib import Path
from collections import defaultdict
from typing import List, Dict, Any, Optional, Tuple

import requests
import esprima
from rich.console import Console
from rich.table import Table
from rich.progress import track

console = Console()

# ------------------------------------------------------------
# 1. Энтропия строки (чем выше, тем вероятнее ключ)
# ------------------------------------------------------------
def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    for x in range(256):
        p_x = data.count(chr(x)) / len(data)
        if p_x > 0:
            entropy += -p_x * math.log2(p_x)
    return entropy

# ------------------------------------------------------------
# 2. Паттерны для поиска критичных строк
# ------------------------------------------------------------
CRITICAL_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key": r"(?i)aws.{0,10}secret.{0,10}['\"]([a-zA-Z0-9\/+=]{40})['\"]",
    "Private Key (PEM)": r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "GitHub Token": r"ghp_[a-zA-Z0-9]{36}",
    "Slack Token": r"xox[baprs]-[a-zA-Z0-9-]{10,48}",
    "Privy App ID": r"(?:privy|app)[-_]?id.{0,10}['\"]([a-zA-Z0-9]{24,})['\"]",
    "Generic API Key": r"(?:api[_-]?key|apikey).{0,10}['\"]([a-zA-Z0-9\-_]{20,60})['\"]",
    "JWT Token": r"eyJ[a-zA-Z0-9\-_]+\.eyJ[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+",
    "Solana Private Key": r"\[\s*\d{1,3}(?:,\s*\d{1,3}){31,63}\s*\]",
}

# Слова для поиска в именах переменных
HIGH_VALUE_VAR_NAMES = {
    "secret", "token", "password", "api_key", "apikey", "auth",
    "credential", "private", "key", "pass", "pwd", "access_key"
}

# Внутренние IP / домены
INTERNAL_URL_PATTERNS = [
    r"https?://(?:10|172\.(?:1[6-9]|2[0-9]|3[0-1])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}(?::[0-9]+)?(?:/[^\s'\"<>]*)",
    r"https?://(?:localhost|127\.0\.0\.1)(?::[0-9]+)?(?:/[^\s'\"<>]*)",
    r"https?://[a-zA-Z0-9.-]*\.(?:internal|local|dev|staging|test)(?:\.[a-zA-Z]+)?(?::[0-9]+)?(?:/[^\s'\"<>]*)?",
    r"https?://[a-zA-Z0-9.-]*\.(?:bybit|byreal)\.(?:local|dev|io\.local)(?::[0-9]+)?(?:/[^\s'\"<>]*)?",
]

# ------------------------------------------------------------
# 3. Анализ одного JS файла через AST
# ------------------------------------------------------------
def analyze_js_file(file_path: Path) -> List[Dict[str, Any]]:
    findings = []
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            code = f.read()
    except Exception:
        return findings

    # Попытка распарсить AST
    try:
        ast = esprima.parseScript(code, {"loc": True, "range": True})
    except Exception:
        # Если не вышло, падаем на обычные регулярки
        return regex_fallback(file_path, code)

    # Обход AST
    def walk(node, parent=None):
        if node is None:
            return
        if isinstance(node, list):
            for item in node:
                walk(item, parent)
        elif isinstance(node, dict):
            node_type = node.get("type")
            loc = node.get("loc", {})
            start_line = loc.get("start", {}).get("line", 0)

            # Ищем присваивания с подозрительными именами переменных
            if node_type == "VariableDeclarator":
                var_name = node.get("id", {}).get("name", "")
                if var_name and any(v in var_name.lower() for v in HIGH_VALUE_VAR_NAMES):
                    init = node.get("init")
                    if init and init.get("type") == "Literal":
                        value = init.get("value")
                        if isinstance(value, str) and len(value) > 8:
                            ent = shannon_entropy(value)
                            # Если строка похожа на ключ (высокая энтропия или длинная)
                            if ent > 3.5 or (len(value) > 30 and ent > 3.0):
                                findings.append({
                                    "file": str(file_path),
                                    "line": start_line,
                                    "type": "Hardcoded Secret in Variable",
                                    "variable": var_name,
                                    "value": value[:50] + "..." if len(value) > 50 else value,
                                    "entropy": round(ent, 2),
                                    "severity": "HIGH",
                                })

            # Ищем вызовы fetch/axios с подозрительными URL
            if node_type == "CallExpression":
                callee = node.get("callee")
                if callee and callee.get("type") == "Identifier":
                    if callee.get("name") in ("fetch", "axios"):
                        args = node.get("arguments", [])
                        if args and args[0].get("type") == "Literal":
                            url = args[0].get("value")
                            if isinstance(url, str):
                                for pattern in INTERNAL_URL_PATTERNS:
                                    if re.search(pattern, url, re.IGNORECASE):
                                        findings.append({
                                            "file": str(file_path),
                                            "line": start_line,
                                            "type": "Internal/Dev URL",
                                            "url": url,
                                            "severity": "MEDIUM",
                                        })
                                        break

            # Ищем литералы с высокой энтропией (любые длинные строки)
            if node_type == "Literal":
                value = node.get("value")
                if isinstance(value, str) and len(value) > 20:
                    # Проверяем паттерны
                    for name, pattern in CRITICAL_PATTERNS.items():
                        if re.search(pattern, value):
                            findings.append({
                                "file": str(file_path),
                                "line": start_line,
                                "type": name,
                                "value": value[:100] + "..." if len(value) > 100 else value,
                                "severity": "CRITICAL",
                            })
                            break
                    else:
                        ent = shannon_entropy(value)
                        if ent > 4.0 and len(value) > 30:
                            findings.append({
                                "file": str(file_path),
                                "line": start_line,
                                "type": "High-entropy String (potential secret)",
                                "value": value[:80] + "..." if len(value) > 80 else value,
                                "entropy": round(ent, 2),
                                "severity": "MEDIUM",
                            })

            for key, val in node.items():
                if key not in ("loc", "range"):
                    walk(val, node)

    walk(ast)
    return findings

# ------------------------------------------------------------
# Резервный вариант – регулярки, если AST сломался
# ------------------------------------------------------------
def regex_fallback(file_path: Path, code: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.split('\n')
    for i, line in enumerate(lines, 1):
        for name, pattern in CRITICAL_PATTERNS.items():
            if re.search(pattern, line):
                findings.append({
                    "file": str(file_path),
                    "line": i,
                    "type": name,
                    "value": line.strip()[:200],
                    "severity": "CRITICAL",
                })
        for pat in INTERNAL_URL_PATTERNS:
            if re.search(pat, line, re.IGNORECASE):
                findings.append({
                    "file": str(file_path),
                    "line": i,
                    "type": "Internal URL",
                    "value": line.strip()[:200],
                    "severity": "MEDIUM",
                })
        # Поиск по именам переменных
        for vname in HIGH_VALUE_VAR_NAMES:
            if re.search(rf"\b{vname}\b.*=\s*['\"]([^'\"]{{8,}})['\"]", line, re.IGNORECASE):
                findings.append({
                    "file": str(file_path),
                    "line": i,
                    "type": f"Hardcoded {vname}",
                    "value": line.strip()[:200],
                    "severity": "HIGH",
                })
    return findings

# ------------------------------------------------------------
# 4. Обработка Source Maps
# ------------------------------------------------------------
def process_sourcemap(map_path: Path) -> List[Dict]:
    """Скачивает исходники из source map и анализирует их."""
    findings = []
    try:
        with open(map_path, 'r', encoding='utf-8') as f:
            smap = json.load(f)
    except:
        return findings

    sources = smap.get("sources", [])
    sources_content = smap.get("sourcesContent", [])
    if not sources_content:
        return findings

    out_dir = map_path.parent / "extracted_sources" / map_path.stem
    out_dir.mkdir(parents=True, exist_ok=True)

    for src_path, content in zip(sources, sources_content):
        if not content:
            continue
        # Сохраняем исходник
        src_file = out_dir / Path(src_path).name
        src_file.write_text(content, encoding='utf-8')
        # Анализируем сохранённый файл
        findings.extend(analyze_js_file(src_file))

    return findings

# ------------------------------------------------------------
# 5. Главная функция
# ------------------------------------------------------------
def main():
    console.print("[bold cyan]Chunk Annihilator v2.0[/]")
    chunks_dir = Path("./chunks")
    if not chunks_dir.exists():
        console.print("[red]Папка chunks не найдена![/]")
        return

    all_findings = []
    js_files = list(chunks_dir.glob("*.js"))
    map_files = list(chunks_dir.glob("*.map"))

    # Сначала обработаем source maps (если есть)
    for mp in track(map_files, description="Обработка Source Maps..."):
        all_findings.extend(process_sourcemap(mp))

    # Затем все JS файлы
    for js in track(js_files, description="Анализ JavaScript чанков..."):
        all_findings.extend(analyze_js_file(js))

    # Группировка по критичности
    by_severity = defaultdict(list)
    for f in all_findings:
        by_severity[f["severity"]].append(f)

    # Вывод в консоль
    table = Table(title="Результаты сканирования")
    table.add_column("Severity", style="bold")
    table.add_column("Count")
    for sev in ["CRITICAL", "HIGH", "MEDIUM"]:
        table.add_row(sev, str(len(by_severity[sev])), style={"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan"}[sev])
    console.print(table)

    # Сохраняем подробный JSON
    report_file = Path("chunk_analysis_report.json")
    with open(report_file, "w", encoding="utf-8") as f:
        json.dump(by_severity, f, indent=2, ensure_ascii=False)

    console.print(f"\n[green]Подробный отчёт сохранён в {report_file}[/]")

    # Выводим топ критических находок
    if by_severity["CRITICAL"]:
        console.print("\n[bold red]ТОП КРИТИЧЕСКИХ НАХОДОК:[/]")
        for idx, item in enumerate(by_severity["CRITICAL"][:5], 1):
            console.print(f"{idx}. {item['type']} в {item['file']}:{item.get('line', '?')}")

if __name__ == "__main__":
    main()