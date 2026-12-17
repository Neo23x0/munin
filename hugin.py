#!/usr/bin/env python3

__AUTHOR__ = 'Max Altgelt'
__VERSION__ = "0.6.0 December 2026"

import argparse
import collections
import configparser
from datetime import datetime
import io
import json
import logging
import os
import requests
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
import zipfile

from colorama import init, Fore, Back, Style

from lib.munin_csv import writeCSV, writeCSVHeader, CSV_FIELDS, CSV_FIELD_ORDER, CSV_FIELD_ORDER_VT_DETECTIONS, CSV_FIELD_ORDER_MALICIOUS_FILTER, CSV_FIELDS_HASHES
import lib.munin_vt as munin_vt
import lib.connections as connections
from lib.helper import generateResultFilename
from lib.munin_stdout import printResult


def _has_imphash(file_info: dict) -> bool:
    """Return True if the result carries a real imphash value ("-", "", None and "False" count as empty)."""
    value = file_info.get('imphash')
    return value is not None and str(value).strip() not in ('', '-', 'False')


def _effective_requests_ca_bundle(ca_bundle: str) -> str:
    """Return the CA bundle Requests will use for the analyzer request."""
    return (ca_bundle
            or os.environ.get("REQUESTS_CA_BUNDLE")
            or os.environ.get("CURL_CA_BUNDLE")
            or requests.certs.where())


def _print_analyzer_tls_help(exc: Exception, ca_bundle: str, debug: bool) -> None:
    """Print actionable guidance for analyzer TLS verification failures."""
    print("[W] TLS certificate verification failed for the retrohunt-analyzer-service: %s" % exc)
    print("[*] Your browser and Python requests may use different CA stores, or the server may provide an "
          "incomplete certificate chain.")
    print("[*] Set RETROHUNT_ANALYZER_CA_BUNDLE in your INI file to an approved PEM CA bundle.")
    print("[*] See README.md: 'TLS certificates for the Retrohunt Analyzer' (macOS/Linux).")
    print("[*] Do not disable TLS certificate verification.")

    if debug:
        print("[D] Python executable: %s" % sys.executable)
        print("[D] Python/OpenSSL: %s / %s" % (sys.version.split()[0], ssl.OPENSSL_VERSION))
        print("[D] requests version: %s" % requests.__version__)
        print("[D] requests default CA bundle: %s" % requests.certs.where())
        print("[D] Effective analyzer CA bundle: %s" % _effective_requests_ca_bundle(ca_bundle))
        print("[D] REQUESTS_CA_BUNDLE: %s" % (os.environ.get("REQUESTS_CA_BUNDLE") or "<not set>"))
        print("[D] CURL_CA_BUNDLE: %s" % (os.environ.get("CURL_CA_BUNDLE") or "<not set>"))
        print("[D] SSL_CERT_FILE: %s" % (os.environ.get("SSL_CERT_FILE") or "<not set>"))
        print("[D] OpenSSL default verify paths: %s" % (ssl.get_default_verify_paths(),))
        traceback.print_exc()


def send_to_analyzer(csv_path: str, url: str, ca_bundle: str = "", debug: bool = False) -> None:
    """POST *csv_path* to the retrohunt-analyzer-service and write the
    returned files (HTML report + optional enriched CSV) next to the CSV.

    The service endpoint is ``POST {url}/api/v1/reports`` which returns an
    ``application/zip`` archive.  Any file inside the ZIP is extracted to the
    same directory as *csv_path*.

    All errors are caught and printed as warnings so the caller's flow is
    never interrupted.

    Args:
        csv_path: Path to the retrohunt results CSV produced by hugin.
        url: Base URL of the retrohunt-analyzer-service
        ca_bundle: Optional path to a PEM CA bundle used only for this request.
        debug: Print detailed TLS and exception diagnostics.
    """
    endpoint = url.rstrip("/") + "/api/v1/reports"
    out_dir = os.path.dirname(os.path.abspath(csv_path))
    ca_bundle = ca_bundle.strip() if ca_bundle else ""
    if ca_bundle == "-":
        ca_bundle = ""

    if ca_bundle and not os.path.isfile(ca_bundle):
        print("[W] Configured analyzer CA bundle does not exist or is not a file: %s" % ca_bundle)
        return

    verify = ca_bundle or True

    print("[*] Sending retrohunt CSV to analyzer service: %s" % endpoint)
    if debug:
        print("[D] Effective analyzer TLS CA bundle: %s" % _effective_requests_ca_bundle(ca_bundle))
    try:
        with open(csv_path, "rb") as fh:
            response = requests.post(
                endpoint,
                files={"file": (os.path.basename(csv_path), fh, "text/csv")},
                timeout=(20, 120),
                verify=verify,
            )
    except requests.exceptions.SSLError as exc:
        _print_analyzer_tls_help(exc, ca_bundle, debug)
        return
    except Exception as exc:
        print("[W] Could not reach retrohunt-analyzer-service: %s" % exc)
        if debug:
            traceback.print_exc()
        return

    if response.status_code != 200:
        print("[W] Retrohunt-analyzer-service returned HTTP %d: %s"
              % (response.status_code, response.text[:200]))
        return

    try:
        with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
            names = zf.namelist()
            for name in names:
                out_path = os.path.join(out_dir, os.path.basename(name))
                with zf.open(name) as src, open(out_path, "wb") as dst:
                    dst.write(src.read())
                print("[+] Analyzer output saved: %s" % out_path)
    except Exception as exc:
        print("[W] Failed to extract analyzer response: %s" % exc)
        return

    enriched = any(n.endswith("_enriched.csv") for n in names)
    if enriched:
        print("[+] Enriched CSV included (Valhalla configured on service)")
    else:
        valhalla_status = response.headers.get("Retrohunt-Valhalla-Status", "").lower()
        if valhalla_status == "ok":
            print("[*] No enriched CSV in response (no hashes matched in the Valhalla DB)")
        elif valhalla_status == "unconfigured":
            print("[*] No enriched CSV in response (Valhalla not configured on service)")
        elif valhalla_status == "failed":
            print("[W] No enriched CSV in response (Valhalla enrichment failed on service)")
        else:
            print("[*] No enriched CSV in response")


def getRetrohuntJob(retrohunt_id, include_unmatched_rules=True):
    """Return the attributes of the retrohunt job (status, YARA source, ...) or None.

    The lookup is best-effort: any error results in a warning and None, so the matches are still written.
    The warning names only the features that depend on the job: the rules without matches are only
    mentioned if they were requested.
    """
    skipped = "rules without matches and rule filters" if include_unmatched_rules else "rule filters"
    try:
        job = munin_vt.getRetrohuntJob(retrohunt_id)
    except Exception as e:
        print("[W] Could not retrieve retrohunt job %s (%s) - %s are not added" % (retrohunt_id, e, skipped))
        return None
    if job is None:
        print("[W] Could not retrieve retrohunt job %s - %s are not added" % (retrohunt_id, skipped))
    return job


def getUnmatchedRuleRows(job, found_files):
    """Return a placeholder row for each rule of the retrohunt that has no matches.

    The rule names are taken from the YARA source of the retrohunt job. Each row
    only contains the rule name, all other CSV columns stay empty.

    The lookup is best-effort: any error results in a warning and no rows, so the
    matches are still written.
    """
    try:
        return _buildUnmatchedRuleRows(job, found_files)
    except Exception as e:
        print("[W] Could not determine rules without matches (%s) - only matches are written" % e)
        return []


def _buildUnmatchedRuleRows(job, found_files):
    if job is None:
        return []
    if job.get('status') != 'finished':
        print("[W] Retrohunt is not finished yet (status: %s, progress: %s%%) - results are incomplete and rules "
              "listed without matches may still match" % (job.get('status', '-'), job.get('progress', '-')))

    rule_names = munin_vt.getYaraRuleNames(job.get('rules') or '')
    matched = {f['matching_rule'] for f in found_files}
    # Every matched rule has to be in the source - if one is missing, the rule names were not parsed correctly
    missing = sorted(matched - set(rule_names))
    if missing:
        print("[W] Matched rule(s) not found in the retrohunt's YARA source: %s - parsing the rule names looks "
              "incomplete, the list of rules without matches may be wrong" % ", ".join(missing))

    unmatched = sorted(r for r in rule_names if r not in matched)
    if unmatched:
        print("[+] %d rule(s) without matches: %s" % (len(unmatched), ", ".join(unmatched)))

    rows = []
    for rule in unmatched:
        row = {field: '' for field in CSV_FIELDS.values()}
        row['matching_rule'] = rule
        row['no_match'] = True
        rows.append(row)
    return rows


def addMaliciousFilters(job, rows):
    """Set the 'malicious_filter' value of every row to the rule's "vt.metadata.analysis_stats.malicious" condition.

    Rules can use a different limit each, so the value is taken per rule ("< 5", "" if the rule has none).
    Returns True if at least one rule has such a condition, i.e. the CSV column is worth writing.

    The lookup is best-effort: any error results in a warning and empty values.
    """
    filters = {}
    if job is not None:
        try:
            filters = munin_vt.getYaraMaliciousFilters(job.get('rules') or '')
        except Exception as e:
            print("[W] Could not determine the malicious filters of the rules (%s)" % e)
    for row in rows:
        row['malicious_filter'] = filters.get(row['matching_rule'], '')
    return any(row['malicious_filter'] for row in rows)


def main():
    init(autoreset=False)

    print(Style.RESET_ALL)
    print(Fore.BLACK + Back.WHITE)
    print("   _    _   _    _   ______  _____  ______   ".ljust(80))
    print("  | |  | | | |  | | | | ____  | |  | |  \\ \\   (.\\ ".ljust(80))
    print("  | |--| | | |  | | | |  | |  | |  | |  | |   |/(\\ ".ljust(80))
    print("  |_|  |_| \\_|__|_| |_|__|_| _|_|_ |_|  |_|    \\ \\\\".ljust(80))
    print("                                               \" \"'\\  ".ljust(80))
    print(" ".ljust(80))
    print("  Result Checker for Virustotal Retrohunts".ljust(80))
    print(("  " + __AUTHOR__ + " - " + __VERSION__ + "").ljust(80))
    print(" ".ljust(80) + Style.RESET_ALL)
    print(Style.RESET_ALL + " ")

    parser = argparse.ArgumentParser(description='Retrohunt Checker')
    parser.add_argument('-r', help='Name for the queried retrohunt', metavar='retrohunt-name', required=True)
    parser.add_argument('-i', help='Name of the ini file that holds the VT API key', metavar='ini-file',
                        default=os.path.dirname(os.path.abspath(__file__)) + '/munin.ini')
    parser.add_argument('--csv-path', help='Write a CSV with the results', default=None)
    parser.add_argument('--debug', action='store_true', default=False, help='Debug output')
    parser.add_argument('--comments', help='Download VirusTotal comments', action='store_true', default=False)
    parser.add_argument('--include-vt-detections', action=argparse.BooleanOptionalAction, default=True, help='Add VT threat label and community (crowdsourced YARA) rule columns to the CSV (on by default)')
    parser.add_argument('--lookup-hash-only', action=argparse.BooleanOptionalAction, default=True, help='Omit the MD5, SHA1 and SHA256 columns from the CSV, keep only the lookup hash (on by default)')
    parser.add_argument('--include-unmatched-rules', action=argparse.BooleanOptionalAction, default=True, help='Add a row containing only the rule name for each rule of the retrohunt that has no matches (on by default)')
    parser.add_argument('--no-comments', help='Deprecated - set by default, doesn\'t do anything', default=False)

    args = parser.parse_args()
    if args.csv_path is None:
        args.csv_path = f"{args.r}.csv"

    # PyMISP error handling > into Nirvana
    logger = logging.getLogger("pymisp")
    logger.setLevel(logging.CRITICAL)
    if args.debug:
        logger.setLevel(logging.DEBUG)

    # Read the config file
    config = configparser.ConfigParser(inline_comment_prefixes=('#', ';'))
    try:
        config.read(args.i)
        munin_vt.VT_PUBLIC_API_KEY = config['DEFAULT']['VT_PUBLIC_API_KEY']
        try:
            connections.setProxy(config['DEFAULT']['PROXY'])
        except KeyError as e:
            print("[E] Your config misses the PROXY field - check the new munin.ini template and add it to your "
                  "config to avoid this error.")
        analyzer_url = config['DEFAULT'].get('RETROHUNT_ANALYZER_URL', '-').strip()
        analyzer_ca_bundle = config['DEFAULT'].get('RETROHUNT_ANALYZER_CA_BUNDLE', '-').strip()
    except Exception as e:
        traceback.print_exc()
        print("[E] Config file '%s' not found or missing field - check the template munin.ini if fields have "
              "changed" % args.i)
        analyzer_url = '-'
        analyzer_ca_bundle = '-'

    print("[+] Retrieving Retrohunt results ...")
    found_files = munin_vt.getRetrohuntResults(args.r, not args.comments, args.debug)
    print("[+] Retrohunt results retrieved")

    # The job holds the YARA source, which is needed for the rules without matches and the per-rule filters
    job = getRetrohuntJob(args.r, args.include_unmatched_rules)

    # Placeholder rows for rules without matches are appended after all matches
    rows = found_files
    if args.include_unmatched_rules:
        rows = found_files + getUnmatchedRuleRows(job, found_files)
    has_malicious_filter = addMaliciousFilters(job, rows)

    csv_filename = args.csv_path

    # Hugin only queries VirusTotal, so columns for providers it never queries
    # (Hybrid Analysis, MalShare, MISP, MISP Events, VALHALLA, URLhaus) would otherwise stay empty and can be removed entirely.
    # 'Comment' is always excluded: it holds inline analyst notes parsed from the input file,
    #   but hugin gets hashes directly from VT retrohunt results — there is no input file to annotate.
    # 'User Comments' is excluded unless --comments is passed, since that flag controls whether
    #   VT user comments are fetched at all; without it the column is always empty.
    # 'Virus' is excluded: it is populated from VT's last_analysis_results (per-vendor detections),
    #   but the retrohunt matching_files endpoint only returns last_analysis_stats — not per-vendor
    #   results. Making an extra GET /files/{hash} call per file would double API requests and hit
    #   rate limits significantly faster, so the column is omitted here.
    # 'URLhaus' is excluded: hugin only queries VirusTotal, it never calls getURLhaus(),
    #   so urlhaus_available is never set and the column would always show False.
    excluded = {'Hybrid Analysis Sample', 'MalShare Sample', 'MISP', 'MISP Events', 'VALHALLA', 'Comment', 'Virus', 'URLhaus'}
    if not args.comments:
        excluded.add('User Comments')
    csv_field_order = [f for f in CSV_FIELD_ORDER if f not in excluded]
    if args.include_vt_detections:
        csv_field_order.extend(CSV_FIELD_ORDER_VT_DETECTIONS)
    if has_malicious_filter:
        csv_field_order.extend(CSV_FIELD_ORDER_MALICIOUS_FILTER)
    if args.lookup_hash_only:
        csv_field_order = [f for f in csv_field_order if f not in CSV_FIELDS_HASHES]
    # Drop the Imphash column entirely when no result has a value for it (e.g. no PE files in the hunt)
    if not any(_has_imphash(f) for f in found_files):
        csv_field_order = [f for f in csv_field_order if f != 'Imphash']

    writeCSVHeader(csv_filename, csv_field_order, include_vendors=False)

    i = 0
    for file_info in rows:
        # Placeholder rows for rules without matches only go to the CSV
        if not file_info.get('no_match'):
            printResult(file_info, i, len(found_files))
            i += 1
        writeCSV(file_info, csv_filename, csv_field_order, include_vendors=False)

    if analyzer_url and analyzer_url != '-' and found_files:
        send_to_analyzer(csv_filename, analyzer_url, analyzer_ca_bundle, args.debug)


if __name__ == '__main__':
    main()
