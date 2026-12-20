#!/usr/bin/env python3
"""Add (or relabel) one labelled case in a diagnose-eval corpus JSON.

Label-first workflow: add the case with its expected finding/confidence/contact BEFORE
running the eval on a held-out split, so the label is never tuned to the model output.

Corpus format (same as --extra-cases):
  {"cases": [{"name": "...", "args": ["path", "--dump", "..."], "expected_top": "..." | null,
              "expected_confidence": "..." | null, "expected_healthy": false,
              "expected_persona": "player", "expected_contact": "mod_author", "split": "dev"}]}

Examples:
  python scripts/eval/add_case.py corpus.json --name wine_flood_case --log C:\\runs\\a\\re2_framework_log.txt \\
      --extra-arg --wine-log --extra-arg C:\\runs\\a\\wine_seh.log --top wine-crash --confidence confirmed \\
      --contact environment --split heldout
  python scripts/eval/add_case.py corpus.json --name wine_flood_case --log ... --healthy --contact none --split dev
  python scripts/eval/add_case.py corpus.json --name wine_flood_case --replace --top wine-exception-flood ...
"""
import argparse
import json
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("corpus", help="corpus JSON file (created when missing)")
    ap.add_argument("--name", required=True, help="unique case name")
    ap.add_argument("--log", default="", help="log path passed as the first diagnose argument (default: keep existing on --replace)")
    ap.add_argument("--extra-arg", action="append", default=[], help="extra diagnose argument appended after the log path (repeatable; e.g. --extra-arg --dump --extra-arg dump.dmp)")
    ap.add_argument("--top", default=None, help="expected top finding id (omit with --healthy)")
    ap.add_argument("--healthy", action="store_true", help="expected healthy=true, expected_top=null")
    ap.add_argument("--confidence", default=None, help="expected confidence (confirmed/likely/possible/info)")
    ap.add_argument("--contact", default=None, help="expected contact target (environment/mod_author/reframework/test_or_mod_call/none)")
    ap.add_argument("--persona", default="player", choices=["player", "author"])
    ap.add_argument("--split", default="heldout", choices=["dev", "heldout"], help="dev = iterate here; heldout = label once, run once")
    ap.add_argument("--replace", action="store_true", help="replace an existing case with the same name")
    args = ap.parse_args()

    corpus_path = Path(args.corpus)
    if corpus_path.is_file():
        data = json.loads(corpus_path.read_text(encoding="utf-8"))
    else:
        data = {"cases": []}
    cases = data.setdefault("cases", [])
    existing_idx = next((i for i, c in enumerate(cases) if c.get("name") == args.name), None)
    if existing_idx is not None and not args.replace:
        print(f"case '{args.name}' already exists; pass --replace to relabel it")
        return 2
    if args.healthy and args.top is not None:
        print("use either --top or --healthy, not both")
        return 2
    if not args.healthy and args.top is None:
        print("provide --top FINDING or --healthy")
        return 2
    prev = cases[existing_idx] if existing_idx is not None else {}
    cmd_args = list(prev.get("args", [])) if (args.replace and not args.log and prev.get("args")) else [args.log] + list(args.extra_arg)
    if not cmd_args or not cmd_args[0]:
        print("--log PATH is required for a new case")
        return 2
    if not Path(cmd_args[0]).exists():
        print(f"warning: log path does not exist on this machine: {cmd_args[0]}")
    case = {
        "name": args.name,
        "args": cmd_args,
        "expected_top": None if args.healthy else args.top,
        "expected_confidence": args.confidence,
        "expected_healthy": bool(args.healthy),
        "expected_persona": args.persona,
        "expected_contact": args.contact if args.contact is not None else (prev.get("expected_contact", "") if args.replace else ""),
        "split": args.split,
    }
    if existing_idx is None:
        cases.append(case)
        verb = "added"
    else:
        cases[existing_idx] = case
        verb = "updated"
    corpus_path.parent.mkdir(parents=True, exist_ok=True)
    corpus_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{verb} case '{args.name}' in {corpus_path} ({len(cases)} case(s)); split={args.split}, expected_top={case['expected_top']}, contact={case['expected_contact']!r}")
    if args.split == "heldout":
        print("held-out reminder: label first, then run the eval once; do not adjust labels after seeing heldout results.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
