#!/usr/bin/env python3
"""Reject stable promotion unless candidate and real-host workflow share protected source."""
import argparse
import json
from pathlib import Path
import re


def validate(candidate, evidence, main_sha, tag_sha):
    tag = candidate.get("tag_name", "")
    if not re.fullmatch(r"v\d+\.\d+\.\d+-rc\.\d+", tag):
        raise ValueError("candidate_tag_required")
    if not candidate.get("prerelease") or candidate.get("draft"):
        raise ValueError("published_candidate_required")
    if tag_sha != main_sha:
        raise ValueError("candidate_must_match_protected_main")
    if (evidence.get("path") != ".github/workflows/host-acceptance.yml"
            or evidence.get("event") != "workflow_dispatch"
            or evidence.get("head_branch") != "main"
            or evidence.get("head_sha") != main_sha
            or evidence.get("conclusion") != "success"):
        raise ValueError("successful_protected_host_workflow_required")
    return tag.split("-rc.")[0]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--evidence-run", type=Path, required=True)
    parser.add_argument("--main-sha", required=True)
    parser.add_argument("--tag-sha", required=True)
    args = parser.parse_args()
    print(validate(json.loads(args.candidate.read_text()), json.loads(args.evidence_run.read_text()), args.main_sha, args.tag_sha))
