"""Tests for adding rules without matches to the hugin CSV."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import hugin
import lib.munin_vt as munin_vt


RULESET = r'''
import "pe"

rule Alpha : tag1 tag2 {
    strings:
        $a = "rule Fake {" // not a rule
        $b = "http://example.com"
    condition:
        $a or $b
}

private rule Helper { condition: true }
global rule Global_One { condition: Helper }
global private rule Hidden { condition: true }

// rule Commented_Line { condition: true }
/*
rule Commented_Block { condition: true }
*/

rule Beta { condition: true } rule Gamma { condition: Beta }
'''


class TestGetYaraRuleNames(unittest.TestCase):
    def test_extracts_non_private_rules_in_order(self):
        self.assertEqual(munin_vt.getYaraRuleNames(RULESET), ["Alpha", "Global_One", "Beta", "Gamma"])

    def test_empty_source(self):
        self.assertEqual(munin_vt.getYaraRuleNames(""), [])

    def test_escaped_quote_in_string(self):
        source = 'rule A { strings: $a = "x\\" rule B" condition: $a }'
        self.assertEqual(munin_vt.getYaraRuleNames(source), ["A"])

    def test_regex_with_block_comment_start(self):
        source = (
            'rule A { strings: $r = /foo\\/*bar/ condition: $r }\n'
            'rule B { condition: true }\n'
            'rule C { condition: true }\n'
            '/* comment */ rule D { condition: true }\n'
        )
        self.assertEqual(munin_vt.getYaraRuleNames(source), ["A", "B", "C", "D"])

    def test_regex_with_quote(self):
        source = 'rule A { strings: $r = /a"b/ condition: $r }\nrule B { strings: $s = "x" condition: $s }'
        self.assertEqual(munin_vt.getYaraRuleNames(source), ["A", "B"])

    def test_regex_with_escaped_slashes_and_modifiers(self):
        source = 'rule A { strings: $r = /http:\\/\\/x/is // comment\n condition: $r }\nrule B { condition: true }'
        self.assertEqual(munin_vt.getYaraRuleNames(source), ["A", "B"])

    def test_regex_in_condition(self):
        source = 'rule A { condition: pe.sections[0].name matches /\\.t"xt/ }\nrule B { condition: true }'
        self.assertEqual(munin_vt.getYaraRuleNames(source), ["A", "B"])

    def test_unterminated_string_does_not_span_lines(self):
        source = 'rule A { strings: $a = "abc\n condition: $a }\nrule B { strings: $b = "x" condition: $b }'
        self.assertEqual(munin_vt.getYaraRuleNames(source), ["A", "B"])


class TestYaraIdentifiersNamedLikeKeywords(unittest.TestCase):
    M = "vt.metadata.analysis_stats.malicious"

    def test_string_named_rule_is_not_a_declaration(self):
        source = ('rule A { strings: $rule = "x" condition: $rule and %s < 5 }\n'
                  'rule B { condition: %s < 7 }' % (self.M, self.M))
        self.assertEqual(munin_vt.getYaraRuleNames(source), ["A", "B"])
        self.assertEqual(munin_vt.getYaraMaliciousFilters(source), {"A": "< 5", "B": "< 7"})

    def test_count_and_offset_named_rule_are_not_declarations(self):
        source = ('rule A { strings: $rule = "x" condition: #rule > 1 and @rule[1] > 2 and %s < 5 }\n'
                  'rule B { condition: true }' % self.M)
        self.assertEqual(munin_vt.getYaraRuleNames(source), ["A", "B"])
        self.assertEqual(munin_vt.getYaraMaliciousFilters(source), {"A": "< 5"})

    def test_private_and_global_modifiers_are_still_found(self):
        source = 'private rule P { condition: true }\nglobal rule G { condition: true }\nrule R { condition: true }'
        self.assertEqual(munin_vt.getYaraRuleNames(source), ["G", "R"])

    def test_string_named_like_operator_is_no_operator(self):
        for name in ("and", "or", "not"):
            source = 'rule A { strings: $%s = "x" condition: $%s and %s < 5 }' % (name, name, self.M)
            self.assertEqual(munin_vt.getYaraMaliciousFilters(source), {"A": "< 5"}, name)
        source = 'rule A { strings: $and = "x" condition: %s < 5 and #and > 1 and @and[1] < 9 }' % self.M
        self.assertEqual(munin_vt.getYaraMaliciousFilters(source), {"A": "< 5"})

    def test_not_equal_is_kept(self):
        source = 'rule A { condition: %s != 0 }' % self.M
        self.assertEqual(munin_vt.getYaraMaliciousFilters(source), {"A": "!= 0"})

    def test_ruleset_is_scanned_once_for_names_and_filters(self):
        source = 'rule A { condition: %s < 5 }  // unique-%s' % (self.M, id(self))
        munin_vt._scanYaraRules.cache_clear()
        munin_vt.getYaraRuleNames(source)
        munin_vt.getYaraMaliciousFilters(source)
        info = munin_vt._scanYaraRules.cache_info()
        self.assertEqual((info.misses, info.hits), (1, 1))


class TestGetRetrohuntJob(unittest.TestCase):
    def test_returns_attributes(self):
        attributes = {"status": "finished", "rules": "rule A { condition: true }"}
        response = MagicMock(ok=True, content=json.dumps({"data": {"attributes": attributes}}).encode())
        with patch("lib.munin_vt.requests.get", return_value=response) as get:
            self.assertEqual(munin_vt.getRetrohuntJob("job-1"), attributes)
        self.assertTrue(get.call_args[0][0].endswith("/retrohunt_jobs/job-1"))

    def test_error_response_returns_none(self):
        response = MagicMock(ok=False, status_code=404, content=b"not found")
        with patch("lib.munin_vt.requests.get", return_value=response):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertIsNone(munin_vt.getRetrohuntJob("job-1"))

    def test_connection_error_returns_none(self):
        with patch("lib.munin_vt.requests.get", side_effect=requests.exceptions.ConnectionError("boom")):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(munin_vt.getRetrohuntJob("job-1"))
        self.assertIn("Could not retrieve retrohunt job job-1", out.getvalue())

    def test_request_has_timeout(self):
        response = MagicMock(ok=True, content=json.dumps({"data": {"attributes": {}}}).encode())
        with patch("lib.munin_vt.requests.get", return_value=response) as get:
            munin_vt.getRetrohuntJob("job-1")
        self.assertIsNotNone(get.call_args.kwargs.get("timeout"))

    def test_null_attributes_returns_none(self):
        response = MagicMock(ok=True, content=json.dumps({"data": {"attributes": None}}).encode())
        with patch("lib.munin_vt.requests.get", return_value=response):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertIsNone(munin_vt.getRetrohuntJob("job-1"))


def _match(rule, sha256):
    info = munin_vt.getEmptyInfo()
    info.update({"hash": sha256, "matching_rule": rule, "comments": 0, "commenter": []})
    return info


class HuginMainBase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.csv_path = os.path.join(self.temp_dir.name, "results.csv")
        self.ini_path = os.path.join(self.temp_dir.name, "test.ini")
        with open(self.ini_path, "w", encoding="utf-8") as ini_file:
            ini_file.write("[DEFAULT]\nVT_PUBLIC_API_KEY = dummy\nPROXY = -\n")
        self.found = [_match("Alpha", "a" * 64), _match("Gamma", "c" * 64)]

    def _run(self, extra_args, job=None, job_error=None):
        argv = ["hugin.py", "-r", "job-1", "-i", self.ini_path, "--csv-path", self.csv_path] + extra_args
        stdout = io.StringIO()
        with patch.object(sys, "argv", argv), \
                patch("hugin.munin_vt.getRetrohuntResults", return_value=list(self.found)), \
                patch("hugin.munin_vt.getRetrohuntJob", return_value=job, side_effect=job_error) as get_job, \
                patch("hugin.printResult") as print_result, \
                contextlib.redirect_stdout(stdout):
            hugin.main()
        with open(self.csv_path, encoding="utf-8") as csv_file:
            lines = csv_file.read().splitlines()
        return lines, stdout.getvalue(), get_job, print_result


class TestHuginMain(HuginMainBase):

    def test_unmatched_rules_are_appended_at_end(self):
        job = {"status": "finished", "rules": RULESET}
        lines, out, _, print_result = self._run(["--include-unmatched-rules"], job)

        header = lines[0].split(";")
        rule_col = header.index("Matching Rule")
        rows = [line.split(";") for line in lines[1:]]
        self.assertEqual([r[rule_col] for r in rows], ["Alpha", "Gamma", "Beta", "Global_One"])
        for row in rows:
            self.assertEqual(len(row), len(header))
        for row in rows[2:]:
            self.assertEqual([v for i, v in enumerate(row) if i != rule_col], [""] * (len(header) - 1))
        self.assertEqual(print_result.call_count, 2)
        self.assertIn("2 rule(s) without matches: Beta, Global_One", out)
        self.assertNotIn("not finished", out)

    def test_running_job_warns_but_adds_rows(self):
        job = {"status": "running", "progress": 42.5, "rules": RULESET}
        lines, out, _, _ = self._run(["--include-unmatched-rules"], job)
        self.assertIn("Retrohunt is not finished yet (status: running, progress: 42.5%)", out)
        self.assertEqual(len(lines), 5)

    def test_job_error_keeps_matches_only(self):
        lines, out, _, _ = self._run(["--include-unmatched-rules"], None)
        self.assertIn("Could not retrieve retrohunt job", out)
        self.assertEqual(len(lines), 3)

    def test_null_rules_keeps_matches(self):
        lines, out, _, _ = self._run(["--include-unmatched-rules"], {"status": "finished", "rules": None})
        self.assertEqual(len(lines), 3)
        self.assertIn("parsing the rule names looks incomplete", out)

    def test_job_error_warning_names_only_requested_features(self):
        _, out, _, _ = self._run(["--include-unmatched-rules"], None)
        self.assertIn("rules without matches and rule filters are not added", out)
        _, out, _, _ = self._run(["--no-include-unmatched-rules"], None)
        self.assertIn("Could not retrieve retrohunt job job-1 - rule filters are not added", out)
        self.assertNotIn("rules without matches", out)
        _, out, _, _ = self._run(["--no-include-unmatched-rules"], job_error=RuntimeError("boom"))
        self.assertIn("Could not retrieve retrohunt job job-1 (boom) - rule filters are not added", out)
        self.assertNotIn("rules without matches", out)

    def test_lookup_exception_keeps_matches(self):
        lines, out, _, _ = self._run(["--include-unmatched-rules"], job_error=RuntimeError("boom"))
        self.assertIn("Could not retrieve retrohunt job job-1 (boom)", out)
        self.assertEqual(len(lines), 3)

    def test_matched_rule_missing_from_source_warns(self):
        job = {"status": "finished", "rules": "rule Alpha { condition: true }\nrule Beta { condition: true }"}
        lines, out, _, _ = self._run(["--include-unmatched-rules"], job)
        self.assertIn("not found in the retrohunt's YARA source: Gamma", out)
        self.assertEqual(len(lines), 4)

    def test_unmatched_rules_enabled_by_default(self):
        lines, _, get_job, _ = self._run([], {"status": "finished", "rules": RULESET})
        get_job.assert_called_once()
        self.assertEqual(len(lines), 5)

    def test_no_flag_adds_no_placeholder_rows(self):
        # The job is still queried once, it also holds the per-rule malicious filters
        lines, _, get_job, _ = self._run(["--no-include-unmatched-rules"], {"status": "finished", "rules": RULESET})
        get_job.assert_called_once()
        self.assertEqual(len(lines), 3)


FILTER_RULESET = r'''
import "vt"

rule Alpha { condition: vt.metadata.analysis_stats.malicious < 5 }
rule Beta { condition: vt.metadata.analysis_stats.malicious <= 12 and filesize < 1MB }
rule Gamma { condition: true }
rule Delta {
    strings: $a = "vt.metadata.analysis_stats.malicious < 99"
    condition:
        // vt.metadata.analysis_stats.malicious < 98
        $a and vt.metadata.analysis_stats.malicious > 1 and vt.metadata.analysis_stats.malicious > 1
}
private rule Hidden { condition: vt.metadata.analysis_stats.malicious < 7 }
rule Eps { condition: vt . metadata . analysis_stats . malicious == 0 }
'''


class TestGetYaraMaliciousFilters(unittest.TestCase):
    def test_limit_per_rule(self):
        self.assertEqual(munin_vt.getYaraMaliciousFilters(FILTER_RULESET), {
            "Alpha": "< 5",
            "Beta": "<= 12",
            "Delta": "> 1",
            "Eps": "== 0",
        })

    def test_multiple_conditions_are_joined_with_and(self):
        source = "rule A { condition: vt.metadata.analysis_stats.malicious > 1 and vt.metadata.analysis_stats.malicious < 9 }"
        self.assertEqual(munin_vt.getYaraMaliciousFilters(source), {"A": "> 1 and < 9"})

    def test_empty_source(self):
        self.assertEqual(munin_vt.getYaraMaliciousFilters(""), {})

    def test_limits_that_are_not_plain_numbers_are_skipped(self):
        for limit in ("0x10", "1KB"):
            source = "rule A { condition: vt.metadata.analysis_stats.malicious < %s }" % limit
            self.assertEqual(munin_vt.getYaraMaliciousFilters(source), {}, limit)

    def _filters(self, condition):
        source = 'import "vt"\nrule A { strings: $a = "x" condition: %s }' % condition
        return munin_vt.getYaraMaliciousFilters(source).get("A")

    def test_and_or_not_are_kept(self):
        m = "vt.metadata.analysis_stats.malicious"
        self.assertEqual(self._filters("%s < 5 and %s > 50" % (m, m)), "< 5 and > 50")
        self.assertEqual(self._filters("%s < 5 or %s > 50" % (m, m)), "< 5 or > 50")
        self.assertEqual(self._filters("not %s < 5" % m), "not < 5")
        self.assertEqual(self._filters("not (%s < 5 or %s > 50)" % (m, m)), "not (< 5 or > 50)")
        self.assertEqual(self._filters("(%s < 5 or %s > 50) and filesize < 1MB" % (m, m)), "< 5 or > 50")
        self.assertEqual(self._filters("%s < 1 or (%s > 3 and %s < 9)" % (m, m, m)), "< 1 or (> 3 and < 9)")

    def test_other_conditions_are_ignored_in_and(self):
        m = "vt.metadata.analysis_stats.malicious"
        condition = "$a and %s < 5 and uint16(0) == 0x5A4D and any of them" % m
        self.assertEqual(self._filters(condition), "< 5")
        condition = "for any i in (1..3) : ( @a[i] < 5 and %s < 3 ) and %s > 1" % (m, m)
        self.assertEqual(self._filters(condition), "> 1")

    def test_or_with_another_operand_is_no_limit(self):
        m = "vt.metadata.analysis_stats.malicious"
        self.assertIsNone(self._filters("$a or %s < 5" % m))
        self.assertIsNone(self._filters("not ($a and %s < 5)" % m))

    def test_too_long_or_too_deep_conditions_are_skipped(self):
        m = "vt.metadata.analysis_stats.malicious"
        self.assertIsNotNone(self._filters(" and ".join("%s != %d" % (m, i) for i in range(30))))
        self.assertIsNone(self._filters(" and ".join("%s != %d" % (m, i) for i in range(120))))
        self.assertIsNotNone(self._filters("not " * 20 + "%s < 5" % m))
        self.assertIsNone(self._filters("not " * 60 + "%s < 5" % m))

    def test_reversed_comparisons_are_flipped(self):
        m = "vt.metadata.analysis_stats.malicious"
        self.assertEqual(self._filters("5 > %s" % m), "< 5")
        self.assertEqual(self._filters("5 >= %s" % m), "<= 5")
        self.assertEqual(self._filters("1 < %s" % m), "> 1")
        self.assertEqual(self._filters("1 <= %s" % m), ">= 1")
        self.assertEqual(self._filters("0 == %s" % m), "== 0")
        self.assertEqual(self._filters("0 != %s" % m), "!= 0")
        self.assertEqual(self._filters("1 < %s and %s < 5" % (m, m)), "> 1 and < 5")
        self.assertIsNone(self._filters("0x10 > %s" % m))

    def test_unparsable_condition_is_skipped(self):
        m = "vt.metadata.analysis_stats.malicious"
        self.assertIsNone(self._filters("(%s < 5" % m))
        self.assertIsNone(self._filters("(%s) < 5" % m))


class TestHuginMaliciousFilterColumn(HuginMainBase):
    def _read(self, lines):
        header = lines[0].split(";")
        col = header.index("Malicious Filter")
        rule_col = header.index("Matching Rule")
        return {line.split(";")[rule_col]: line.split(";")[col] for line in lines[1:]}

    def test_column_has_limit_of_each_rule(self):
        job = {"status": "finished", "rules": FILTER_RULESET + "rule Epsilon_Unmatched { condition: vt.metadata.analysis_stats.malicious < 3 }"}
        self.found = [_match("Alpha", "a" * 64), _match("Gamma", "c" * 64)]
        lines, _, _, _ = self._run([], job)
        values = self._read(lines)
        self.assertEqual(values["Alpha"], "< 5")
        self.assertEqual(values["Gamma"], "")  # matched rule without a condition, not "False"
        self.assertEqual(values["Epsilon_Unmatched"], "< 3")  # placeholder row of an unmatched rule
        for line in lines[1:]:
            self.assertEqual(len(line.split(";")), len(lines[0].split(";")))

    def test_column_only_written_when_a_rule_has_a_filter(self):
        lines, _, _, _ = self._run([], {"status": "finished", "rules": RULESET})
        self.assertNotIn("Malicious Filter", lines[0].split(";"))

    def test_column_missing_without_job(self):
        lines, _, _, _ = self._run([], None)
        self.assertNotIn("Malicious Filter", lines[0].split(";"))


if __name__ == "__main__":
    unittest.main()
