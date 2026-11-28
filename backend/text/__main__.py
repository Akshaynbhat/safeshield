"""Text lane commands. The downloads are the only things here that use the network."""

import argparse
import sys
from pathlib import Path

from backend.text import model_bundle, scam_classifier
from backend.text.ner import MODEL_ID, MODEL_REVISION
from backend.text.ner import download_model as download_ner
from backend.text.scam_classifier import download_model as download_scam_classifier
from backend.text.scam_model import download_model as download_scam_model
from backend.text.threat_list import download_threat_list
from backend.text.verify_models import download_models as download_verification


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m backend.text")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("download-ner", help=f"download {MODEL_ID} at revision {MODEL_REVISION[:7]} (about 433 MB)")
    commands.add_parser("download-verification", help="download the two claim comparison models (about 470 MB)")
    commands.add_parser("download-scam-model", help="download the phishing model used alongside the scam rules (about 268 MB)")
    commands.add_parser("download-scam-classifier", help="download the scam-message model that scores messages (about 268 MB)")
    commands.add_parser("download-threat-list", help="save the URLhaus list of reported malware links, used locally (no key needed)")
    pack = commands.add_parser("pack-scam-classifier", help="write this project's trained model to a zip, to move it to another machine (about 485 MB)")
    pack.add_argument("zip", type=Path)
    install = commands.add_parser("install-scam-classifier", help="put a packed model in place, if every file is the measured one")
    install.add_argument("zip", type=Path)
    commands.add_parser("check-scam-classifier", help="say which scam-message model this machine will use, and why")
    args = parser.parse_args()
    if args.command.endswith("-scam-classifier") and not args.command.startswith("download"):
        try:
            if args.command == "pack-scam-classifier":
                print(f"{args.zip}: {model_bundle.pack(args.zip):,} bytes, every file checked")
            elif args.command == "install-scam-classifier":
                print(f"Installed in {model_bundle.install(args.zip)}, every file checked")
            else:
                reason = scam_classifier.fallback_reason()
                print(f"Ready: {scam_classifier.active_model_label()}" if reason is None else f"NOT READY. {reason}")
                sys.exit(0 if reason is None else 1)
        except model_bundle.BundleError as error:
            sys.exit(str(error))
        return
    if args.command == "download-ner":
        print(download_ner())
    elif args.command == "download-threat-list":
        path, count = download_threat_list()
        print(f"{count} addresses saved to {path}")
    elif args.command == "download-scam-classifier":
        print(download_scam_classifier())
    elif args.command == "download-scam-model":
        print(download_scam_model())
    else:
        print("\n".join(download_verification()))


if __name__ == "__main__":
    main()
