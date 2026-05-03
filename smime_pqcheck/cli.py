from __future__ import annotations

import argparse
import json
import sys

from .archive import analyze_archive
from .cert_lint import lint_certificate
from .cms_lint import lint_cms
from .policy import Policy


def _policy_from_args(args) -> Policy:
    return Policy.from_file(args.policy) if args.policy else Policy.pqc_only()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="PQC migration verifier for S/MIME/CMS EnvelopedData")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_cert = sub.add_parser("cert", help="lint an X.509 S/MIME certificate")
    p_cert.add_argument("certificate")

    p_cms = sub.add_parser("cms", help="lint a CMS/S/MIME EnvelopedData object")
    p_cms.add_argument("input")
    p_cms.add_argument("--policy", help="YAML policy file")

    p_arc = sub.add_parser("archive", help="analyze a directory of S/MIME/CMS objects")
    p_arc.add_argument("directory")
    p_arc.add_argument("--policy", help="YAML policy file")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "cert":
            print(json.dumps(lint_certificate(args.certificate), indent=2))
        elif args.cmd == "cms":
            policy = _policy_from_args(args)
            print(json.dumps(lint_cms(args.input, policy).to_dict(), indent=2))
        elif args.cmd == "archive":
            policy = _policy_from_args(args)
            print(json.dumps(analyze_archive(args.directory, policy), indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
