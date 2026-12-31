# -*- coding: utf-8 -*-
"""Verify i18n completeness: every language has exactly the en key set,
no empty values. Prints per-language key counts and a total; exit 1 on any gap.
Run: python verify_i18n.py
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n import STRINGS, LANG_ORDER  # noqa: E402

def main():
    base = set(STRINGS["en"])
    total_missing = 0
    total_extra = 0
    print(f"languages={len(LANG_ORDER)} keys_per_language={len(base)}")
    for lang in LANG_ORDER:
        d = STRINGS.get(lang, {})
        missing = sorted(base - set(d))
        extra = sorted(set(d) - base)
        empty = sorted(k for k, v in d.items() if not str(v).strip())
        total_missing += len(missing) + len(empty)
        total_extra += len(extra)
        print(f"{lang}: keys={len(d)} missing={len(missing)} extra={len(extra)} empty={len(empty)}")
        for k in missing:
            print(f"  MISSING {lang}:{k}")
        for k in empty:
            print(f"  EMPTY {lang}:{k}")
    print(f"TOTAL entries={sum(len(STRINGS[l]) for l in LANG_ORDER)} missing_or_empty={total_missing} extra={total_extra}")
    print("I18N-OK" if total_missing == 0 and total_extra == 0 and set(STRINGS) == set(LANG_ORDER) else "I18N-NG")
    return 0 if total_missing == 0 and total_extra == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())
