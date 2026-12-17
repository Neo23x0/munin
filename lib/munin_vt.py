import functools
from datetime import datetime
import json
import math
import requests
import os
import re
import traceback
import time
from lib.connections import PROXY

RETROHUNT_URL = 'https://www.virustotal.com/api/v3/intelligence/retrohunt_jobs'
VT_COMMENT_API = 'https://www.virustotal.com/api/v3/files/%s/comments?relationships=author'
VT_USER_API = 'https://www.virustotal.com/api/v3/users/%s'
VT_REPORT_URL = 'https://www.virustotal.com/api/v3/files/%s'

VT_PUBLIC_API_KEY = "-"

def getVTInfo(hash, debug=False, vtallvendors=False, QUOTA_EXCEEDED_WAIT_TIME=600, vtwaitquota=False):
    """
    Retrieves many different attributes of a sample from Virustotal via its hash
    :param hash:
    :return:
    """
    # Prepare VT API request
    headers = {"x-apikey": VT_PUBLIC_API_KEY}
    success = False
    while not success:
        try:
            response_dict_code = requests.get(VT_REPORT_URL % hash, headers=headers, proxies=PROXY)
            response_dict = json.loads(response_dict_code.content.decode("utf-8"))
            success = True
            if response_dict_code.status_code == 429:
                print("VirusTotal Quota exceeded.")

                # only wait if --vtwaitquota to avoid breaking change, and users might be interessested in the results of the other services
                if vtwaitquota:
                    print("Waiting for %d seconds before next try." % QUOTA_EXCEEDED_WAIT_TIME)
                    time.sleep(QUOTA_EXCEEDED_WAIT_TIME)

                    # to stay in while loop
                    success = False
        except Exception as e:
            if debug:
                traceback.print_exc()
    if not response_dict_code.ok:
        if debug or not ("error" in response_dict and "code" in response_dict["error"] and "NotFoundError" in response_dict["error"]["code"]):
            print("[D] Received error message from VirusTotal: Status code %d, message %s" % (response_dict_code.status_code,  response_dict_code.content))
        info = getEmptyInfo()
        info['hash'] = hash
        return info

    info = processVirustotalSampleInfo(response_dict["data"], debug, vtallvendors)
    if "sha256" in info:
        info.update(searchVirustotalComments(info["sha256"], debug))

    info['hash'] = hash
    info['tags'] = uniqList(info['tags'])

    # Harmless - TODO: Legacy features
    if "Probably harmless!" in response_dict_code:
        info['harmless'] = True
    # Microsoft Software
    if "This file belongs to the Microsoft Corporation software catalogue." in response_dict_code:
        info['mssoft'] = True
    return info

def uniqList(listx):
    # returns the unique elements of a list
    return list(set(listx))

def getRetrohuntResults(retrohunt_id, no_comments=False, debug=False, vtallvendors=False):
    headers = { 'x-apikey': VT_PUBLIC_API_KEY}
    url = "%s/%s/matching_files?limit=300" % (RETROHUNT_URL, retrohunt_id)
    files = []
    while True:
        response = requests.get(url, headers=headers, proxies=PROXY)

        if not response.ok:
            print("[E] Error response from VT: Status code %d, message %s" % (response.status_code, response.content))
            break

        try:
            response_json = json.loads(response.content)
        except ValueError:
            print("[E] Non-JSON response from VT: Message %s" % response.content)
            break

        for file in response_json["data"]:
            if "error" in file:
                print("[W] Skipping file {} due to error: {}".format(file["id"], file["error"]["message"]))
                continue
            file_info = processVirustotalSampleInfo(file, debug, vtallvendors)
            file_info['hash'] = file["id"]  # Add hash info manually, since no original hash exists
            file_info['matching_rule'] = file["context_attributes"]["rule_name"]
            if not no_comments:
                file_info.update(searchVirustotalComments(file["id"]))
            else:
                file_info.update({
                    "comments": 0,
                    "commenter": []
                })

            file_info['tags'] = uniqList(file_info['tags'])

            files.append(file_info)

        # Print dot to indicate progress
        print(".", end="")

        if "next" in response_json["links"]:
            url = response_json["links"]["next"]
        else:
            break
    return sorted(files, key = lambda i: i['matching_rule'])


def getRetrohuntJob(retrohunt_id):
    """
    Retrieves the attributes of a retrohunt job (status, progress, submitted YARA rules, ...)
    :param retrohunt_id:
    :return: attributes dict or None on error
    """
    headers = { 'x-apikey': VT_PUBLIC_API_KEY}
    url = "%s/%s" % (RETROHUNT_URL, retrohunt_id)
    try:
        response = requests.get(url, headers=headers, proxies=PROXY, timeout=(20, 120))
    except requests.exceptions.RequestException as e:
        print("[E] Could not retrieve retrohunt job %s: %s" % (retrohunt_id, e))
        return None

    if not response.ok:
        print("[E] Error response from VT: Status code %d, message %s" % (response.status_code, response.content))
        return None

    try:
        response_json = json.loads(response.content)
        attributes = response_json["data"]["attributes"]
        if not isinstance(attributes, dict):
            raise TypeError("attributes is not an object")
        return attributes
    except (ValueError, KeyError, TypeError):
        print("[E] Unexpected response from VT: Message %s" % response.content)
        return None


# Tokens that can contain text looking like a rule declaration or a comment marker. Follows the YARA lexer:
# text strings and regexes can't span lines, and since YARA uses '\' for division, a '/' outside a comment
# always starts a regex. Comments must be tried before regexes, a regex can't start with '*' or be empty.
# String literals are kept (with their content removed), comments and regexes are replaced by a space.
YARA_STRINGS_AND_COMMENTS = re.compile(
    r'"(?:\\.|[^"\\\n])*"'          # text string
    r'|/\*.*?\*/'                   # block comment
    r'|//[^\n]*'                    # line comment
    r'|/(?:\\.|[^/\\\n])+/[is]*',   # regex with optional modifiers
    re.DOTALL)
# The lookbehind skips string identifiers, variables and the like (e.g. "$rule", "#rule", "@rule") in conditions
YARA_RULE_DECLARATION = re.compile(r'(?<![\w$#@!])((?:(?:private|global)\s+)*)rule\s+([A-Za-z_]\w*)')


@functools.lru_cache(maxsize=1)
def _scanYaraRules(rules_source):
    """
    Removes the strings, comments and regexes of a YARA ruleset and finds its rule declarations
    The result is cached, so hugin parses the (possibly large) ruleset only once for the rule names and filters
    :param rules_source: YARA ruleset as text
    :return: (cleaned source, tuple of rule declaration matches in source order)
    """
    cleaned = YARA_STRINGS_AND_COMMENTS.sub(lambda m: '""' if m.group(0).startswith('"') else ' ', rules_source)
    return cleaned, tuple(YARA_RULE_DECLARATION.finditer(cleaned))


def getYaraRuleNames(rules_source):
    """
    Extracts the names of all non-private rules from a YARA ruleset
    Private rules are skipped since VT never reports matches for them
    :param rules_source: YARA ruleset as text
    :return: list of rule names in source order
    """
    _, declarations = _scanYaraRules(rules_source)
    return [m.group(2) for m in declarations if 'private' not in m.group(1).split()]


# Tokens of a YARA condition: string identifiers/counts/offsets ($and, #a, @a), negated words, words/numbers,
# two-character operators, any other single character. "$and" must stay one token so it isn't read as an
# operator, while "!=" must not be split into "!" and "=".
YARA_CONDITION_TOKEN = re.compile(r'[$#@]\w*|!\w+|\w+|<=|>=|==|!=|<<|>>|\S')
YARA_CONDITION_START = re.compile(r'(?<![\w$#@!])condition\s*:')
YARA_MALICIOUS_OPERATORS = ('<=', '>=', '==', '!=', '<', '>')
YARA_MALICIOUS_FLIPPED = {'<': '>', '>': '<', '<=': '>=', '>=': '<=', '==': '==', '!=': '!='}
YARA_MALICIOUS_PREFIX = ['vt', '.', 'metadata', '.', 'analysis_stats', '.', 'malicious']


def _parseYaraCondition(tokens):
    """
    Parses the boolean structure (or > and > not, parentheses) of a YARA condition
    Everything that is not a boolean operator or group is kept as an opaque atom, only comparisons like
    "vt.metadata.analysis_stats.malicious < 5" are recognized.
    :return: tree of ('M', op, number), ('O',), ('and', [..]), ('or', [..]) and ('not', node)
    """
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def advance():
        nonlocal pos
        pos += 1

    def parseOr():
        operands = [parseAnd()]
        while peek() == 'or':
            advance()
            operands.append(parseAnd())
        return operands[0] if len(operands) == 1 else ('or', operands)

    def parseAnd():
        operands = [parseNot()]
        while peek() == 'and':
            advance()
            operands.append(parseNot())
        return operands[0] if len(operands) == 1 else ('and', operands)

    def parseNot():
        if peek() == 'not':
            advance()
            return ('not', parseNot())
        return parsePrimary()

    def collectAtom():
        # Everything up to the next "and"/"or" or the end of the enclosing group, nested parentheses included
        nonlocal pos
        atom = []
        depth = 0
        while pos < len(tokens):
            token = tokens[pos]
            if depth == 0 and token in ('and', 'or', ')'):
                break
            if token == '(':
                depth += 1
            elif token == ')':
                depth -= 1
            atom.append(token)
            pos += 1
        if depth != 0 or not atom:
            raise ValueError("unbalanced or empty condition")
        return atom

    def parsePrimary():
        if peek() == '(':
            advance()
            inner = parseOr()
            if peek() != ')':
                raise ValueError("missing closing parenthesis")
            advance()
            if peek() in (None, 'and', 'or', ')'):
                return inner
            # Not a group but the start of a larger expression, e.g. "(a + b) > 3"
            collectAtom()
            return ('O',)
        atom = collectAtom()
        if len(atom) == len(YARA_MALICIOUS_PREFIX) + 2:
            if (atom[:len(YARA_MALICIOUS_PREFIX)] == YARA_MALICIOUS_PREFIX
                    and atom[-2] in YARA_MALICIOUS_OPERATORS and atom[-1].isdecimal() and atom[-1].isascii()):
                return ('M', atom[-2], int(atom[-1]))
            if (atom[2:] == YARA_MALICIOUS_PREFIX
                    and atom[1] in YARA_MALICIOUS_FLIPPED and atom[0].isdecimal() and atom[0].isascii()):
                return ('M', YARA_MALICIOUS_FLIPPED[atom[1]], int(atom[0]))
        return ('O',)

    tree = parseOr()
    if pos != len(tokens):
        raise ValueError("unexpected token %r" % tokens[pos])
    return tree


def _reduceYaraCondition(node):
    """
    Reduces a parsed condition to the part that has to be true for the rule to match, regarding only the
    malicious count: parts without such a comparison are dropped from an "and", while an "or" with such a part
    (or a "not" of an incomplete part) doesn't limit the rule at all.
    :return: (reduced node or None if the rule isn't limited, True if nothing was dropped)
    """
    kind = node[0]
    if kind == 'M':
        return node, True
    if kind == 'O':
        return None, False
    if kind == 'not':
        child, exact = _reduceYaraCondition(node[1])
        if child is None or not exact:
            return None, False
        return ('not', child), True
    parts = [_reduceYaraCondition(child) for child in node[1]]
    exact = all(part_exact for _, part_exact in parts)
    children = [child for child, _ in parts if child is not None]
    if kind == 'or' and len(children) != len(parts):
        return None, False
    if not children:
        return None, False
    return (children[0] if len(children) == 1 else (kind, children)), exact


# Limits of the Retrohunt Analyzer service, longer or deeper conditions would be dropped there without a hint
YARA_FILTER_MAX_LENGTH = 1000
YARA_FILTER_MAX_DEPTH = 50


def _yaraFilterDepth(node):
    """Nesting depth of a reduced condition (groups and "not")"""
    if node[0] == 'M':
        return 1
    children = [node[1]] if node[0] == 'not' else node[1]
    return 1 + max(_yaraFilterDepth(child) for child in children)


def _formatYaraFilter(node):
    """Formats a reduced condition like "< 5 and > 50", "< 5 or > 50" or "not < 5" (nested groups in parentheses)"""
    kind = node[0]
    if kind == 'M':
        return "%s %d" % (node[1], node[2])
    if kind == 'not':
        text = _formatYaraFilter(node[1])
        return "not (%s)" % text if node[1][0] in ('and', 'or') else "not %s" % text
    texts = []
    for child in node[1]:
        text = _formatYaraFilter(child)
        if child[0] in ('and', 'or') and child[0] != kind:
            text = "(%s)" % text
        if text not in texts:
            texts.append(text)
    return (" %s " % kind).join(texts)


def getYaraMaliciousFilters(rules_source):
    """
    Extracts the condition on "vt.metadata.analysis_stats.malicious" of each non-private rule
    The limit can differ from rule to rule, and can combine several comparisons with and/or/not, e.g.
    "< 5", "< 5 and > 1" or "< 5 or > 50". Conditions in strings and comments are ignored, a condition of
    a global rule is not inherited by the other rules. Rules that aren't limited by such a condition
    (also because an "or" has another operand), conditions that can't be parsed and very long or deeply
    nested conditions are left out.
    :param rules_source: YARA ruleset as text
    :return: dict rule name -> condition like "< 5 or > 50"
    """
    cleaned, declarations = _scanYaraRules(rules_source)
    filters = {}
    for i, declaration in enumerate(declarations):
        if 'private' in declaration.group(1).split():
            continue
        end = declarations[i + 1].start() if i + 1 < len(declarations) else len(cleaned)
        body = cleaned[declaration.end():end]
        start = YARA_CONDITION_START.search(body)
        if not start or '}' not in body:
            continue
        condition = body[start.end():body.rindex('}')]
        try:
            tokens = YARA_CONDITION_TOKEN.findall(condition)
            reduced, _ = _reduceYaraCondition(_parseYaraCondition(tokens))
        except (ValueError, RecursionError):
            continue
        if reduced is None or _yaraFilterDepth(reduced) > YARA_FILTER_MAX_DEPTH:
            continue
        text = _formatYaraFilter(reduced)
        if len(text) <= YARA_FILTER_MAX_LENGTH:
            filters[declaration.group(2)] = text
    return filters


def convertSize(size_bytes):
    """
    Converts number of bytes to a readable form
    Source: https://stackoverflow.com/questions/5194057/better-way-to-convert-file-sizes-in-python
    :param size_bytes:
    :return:
    """
    if size_bytes == 0:
       return "0B"
    size_name = ("B", "KB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB")
    i = int(math.floor(math.log(size_bytes, 1024)))
    p = math.pow(1024, i)
    s = round(size_bytes / p, 2)
    return "%s %s" % (s, size_name[i])

def getEmptyInfo():
    return {
        'hash': '-',
        "result": "- / -",
        "virus": "-",
        "last_submitted": "-",
        "first_submitted": "-",
        "filenames": "-",
        "filetype": "-",
        "rating": "unknown",
        "positives": 0,
        "imphash": "-",
        "harmless": False,
        "revoked": False,
        "signed": False,
        "expired": False,
        "mssoft": False,
        "vendor_results": {},
        "signer": "-",
        "vt_queried": True,
        "tags": [],
        "copyright": "-", 
        "description": "-",
        "threat_label": "-",
        "community_rules": "-",
        "times_submitted": 0, 
        "reputation": 0, 
        "filesize": 0}

def get_crossplatfrom_basename(path):
    return os.path.basename(path.replace("\\", "/"))

def processVirustotalSampleInfo(sample_info, debug=False, VENDORS=['ALL']):
    """
    Processes a v3 API information dictionary of a sample and extracts useful data
    """
    info = getEmptyInfo()

    try:
        if 'attributes' not in sample_info:
            return info
        # Get file names
        info['filenames'] = list(set(map(get_crossplatfrom_basename, sample_info['attributes']['names'])))
        if 'meaningful_name' in sample_info['attributes']:
            meaningful_name = get_crossplatfrom_basename(sample_info['attributes']['meaningful_name'])
            if meaningful_name in info['filenames']:
                info['filenames'].remove(meaningful_name) # Prevent duplicate name by removing the other occurrence
            info['filenames'].insert(0, meaningful_name) # Insert meaningful name to be first, if available

        info["filenames"] = ", ".join(info['filenames']).replace(';', '_')
        # Get file type
        info['filetype'] = sample_info['attributes']['type_description']
        # Get file size
        info['filesize'] = convertSize(sample_info['attributes']['size'])
        # Get tags
        info['tags'] = sample_info['attributes']['tags']
        # First submission
        info['first_submitted'] = datetime.utcfromtimestamp(
            sample_info['attributes']['first_submission_date']
        ).strftime('%Y-%m-%d %H:%M:%S')
        # Times submitted
        info['times_submitted'] = sample_info['attributes']['times_submitted']
        # Reputation
        info['reputation'] = sample_info['attributes']['reputation']

        # Exiftool
        if 'exiftool' in sample_info['attributes']:
            if 'LegalCopyright' in sample_info['attributes']['exiftool']:
                # Get copyright
                if 'LegalCopyright' in sample_info['attributes']['exiftool']:
                    info['copyright'] = sample_info['attributes']['exiftool']['LegalCopyright']
                # Get description
                if 'FileDescription' in sample_info['attributes']['exiftool']:
                    info['description'] = sample_info['attributes']['exiftool']['FileDescription']
        # PE Info
        if 'pe_info' in sample_info['attributes']:
            if 'imphash' in sample_info['attributes']['pe_info']:
                # Get additional information
                info['imphash'] = sample_info['attributes']['pe_info']['imphash']
        # PE Signature
        if 'signature_info' in sample_info['attributes']:
            # Signer
            if 'signers' in sample_info['attributes']['signature_info']:
                info['signer'] = sample_info['attributes']['signature_info']['signers']
            # Valid
            if 'verified' in sample_info['attributes']['signature_info']:
                if sample_info['attributes']['signature_info']['verified'] == "Signed":
                    info['signed'] = True
                if "Revoked" in sample_info['attributes']['signature_info']['verified']:
                    info['revoked'] = True
                if "Expired" in sample_info['attributes']['signature_info']['verified']:
                    info['expired'] = True

        # Hashes
        info["md5"] = sample_info['attributes']['md5']
        info["sha1"] = sample_info['attributes']['sha1']
        info["sha256"] = sample_info['attributes']['sha256']
        # AV matches
        info["positives"] = sample_info["attributes"]["last_analysis_stats"]["malicious"] + sample_info["attributes"]["last_analysis_stats"]["suspicious"]
        info["total"] = sample_info["attributes"]["last_analysis_stats"]["undetected"] + sample_info["attributes"]["last_analysis_stats"]["malicious"] + sample_info["attributes"]["last_analysis_stats"]["suspicious"] + sample_info["attributes"]["last_analysis_stats"]["harmless"]
        if info["positives"] == 0:
            info["rating"] = "clean"
        elif info["positives"] <= 10:
            info["rating"] = "suspicious"
        else:
            info["rating"] = "malicious"

        info["last_submitted"] = datetime.utcfromtimestamp(
            sample_info['attributes']['last_submission_date']
        ).strftime('%Y-%m-%d %H:%M:%S')
        # Suggested threat label
        threat_label = (sample_info['attributes'].get('popular_threat_classification') or {}).get('suggested_threat_label')
        if threat_label:
            info['threat_label'] = threat_label
        # Community (crowdsourced YARA) rules
        rule_names = []
        for res in sample_info['attributes'].get('crowdsourced_yara_results') or []:
            name = res.get('rule_name')
            if name and name not in rule_names:
                rule_names.append(name)
        if rule_names:
            info['community_rules'] = ", ".join(rule_names)
        # Virus Name
        scans = sample_info['attributes']['last_analysis_results']
        virus_names = []
        info["vendor_results"] = {}

        # limit output of VT vendor scan results to those named in VENDORS, unless it's 'ALL'
        if VENDORS[0] == 'ALL':
            loop_vendors = scans
        else:
            loop_vendors = VENDORS

        for vendor in loop_vendors:
            if vendor in scans:
                if scans[vendor]["result"]:
                    virus_names.append("{0}: {1}".format(vendor, scans[vendor]["result"]))
                    info["vendor_results"][vendor] = scans[vendor]["result"]
                else:
                    info["vendor_results"][vendor] = "-"
            else:
                info["vendor_results"][vendor] = "-"

        if len(virus_names) > 0:
            info["virus"] = " / ".join(virus_names)

    except Exception:
        if debug:
            traceback.print_exc()
    finally:
        # Return the info dictionary
        return info

def searchVirustotalComments(sha256, debug=False):
    info = {
        "comments": 0,
        "commenter": ['-'],
        "tags": []
    }

    try:
        headers = { 'x-apikey': VT_PUBLIC_API_KEY}
        # Comments
        r_code_comments = requests.get(VT_COMMENT_API % sha256, headers=headers, proxies=PROXY)
        if not r_code_comments.ok:
            if debug:
                print("[D] Could not query comments for sample %s" % sha256)
            return info

        r_comments = json.loads(r_code_comments.content.decode("utf-8"))
        #print(json.dumps(r_comments, indent=4, sort_keys=True))
        info['comments'] = len(r_comments['data'])
        if len(r_comments['data']) > 0:
            info['commenter'] = []
            for com in r_comments['data']:
                info['commenter'].append(com['relationships']['author']['data']['id'])
                info['tags'].extend(com['attributes']['tags'])


    except Exception:
        if debug:
            traceback.print_exc()
    return info

def checkVirustotalQuota(VT_USERID):

    try:
        headers = { 'x-apikey': VT_PUBLIC_API_KEY}
        # User info
        r_user = requests.get(VT_USER_API % VT_USERID, headers=headers, proxies=PROXY)
        if not r_user.ok:
            print("[D] Could not query quota for user %s" % VT_USERID)
            return 

        r_user_json = json.loads(r_user.content.decode("utf-8"))
        #print(json.dumps(r_user_json, indent=4, sort_keys=True))

        quota_used_day = r_user_json['data']['attributes']['quotas']['api_requests_daily']['used']
        quota_allowed_day = r_user_json['data']['attributes']['quotas']['api_requests_daily']['allowed']
        quota_used_month = r_user_json['data']['attributes']['quotas']['api_requests_monthly']['used']
        quota_allowed_month = r_user_json['data']['attributes']['quotas']['api_requests_monthly']['allowed']
        return quota_used_day, quota_allowed_day, quota_used_month, quota_allowed_month

    except Exception:
        if debug:
            traceback.print_exc()
    return info
def commentVTSample(resource, comment):
    """
    Posts a comment on a certain sample
    :return:
    """
    params = {
        'apikey': VT_PUBLIC_API_KEY,
        'resource': resource,
        'comment': comment
    }
    response = requests.post('https://www.virustotal.com/vtapi/v2/comments/put', params=params, proxies=PROXY)
    response_json = response.json()
    if response_json['response_code'] != 1:
        print("[E] Error posting comment: %s" % response_json['verbose_msg'])
    else:
        printHighlighted("SUCCESSFULLY COMMENTED")
