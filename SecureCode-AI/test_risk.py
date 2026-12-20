import unittest

from backend.classification import (
    CWE_METADATA,
    RULE_CWE_BY_LANGUAGE,
    SEVERITY_LEVELS,
    classify_finding,
)
from backend.risk import calculate_risk, risk_level_for_score
from backend.scan_result import normalize_findings


class ClassificationTests(unittest.TestCase):
    def test_severity_levels_and_cwe_default_severity_mapping(self):
        self.assertEqual(SEVERITY_LEVELS, ('Critical', 'High', 'Medium', 'Low', 'Informational'))
        cases = [
            ('python', 'SC001', 'CWE-89', 'SQL Injection', 'High'),
            ('python', 'SC005', 'CWE-327', 'Use of a Broken or Risky Cryptographic Algorithm', 'Medium'),
            ('java', 'JAVA004', 'CWE-502', 'Deserialization of Untrusted Data', 'High'),
            ('javascript', 'JS007', 'CWE-79', 'Cross-Site Scripting (XSS)', 'High'),
        ]
        for language, rule_id, cwe_id, name, severity in cases:
            with self.subTest(language=language, rule=rule_id):
                result = classify_finding({'rule_id': rule_id}, language)
                self.assertEqual(result['cwe_id'], cwe_id)
                self.assertEqual(result['cwe_name'], name)
                self.assertEqual(result['severity'], severity)
                self.assertEqual(result['source'], 'static')

    def test_cwe_rule_metadata_covers_all_scanner_rule_families(self):
        self.assertTrue(RULE_CWE_BY_LANGUAGE['python'])
        self.assertTrue(RULE_CWE_BY_LANGUAGE['java'])
        self.assertTrue(RULE_CWE_BY_LANGUAGE['javascript'])
        for language, rules in RULE_CWE_BY_LANGUAGE.items():
            with self.subTest(language=language):
                self.assertTrue(all(cwe in CWE_METADATA for cwe in rules.values()))

    def test_explicit_known_severity_is_preserved_and_invalid_severity_is_normalized(self):
        explicit = classify_finding({'rule_id': 'JS006', 'severity': 'Low'}, 'javascript')
        self.assertEqual(explicit['severity'], 'Low')
        invalid = classify_finding({'rule_id': 'SC001', 'severity': 'Urgent'}, 'python')
        self.assertEqual(invalid['severity'], 'High')

    def test_unknown_cwe_is_preserved_and_labeled_unknown(self):
        result = classify_finding({
            'rule_id': 'CUSTOM-1', 'cwe_id': 'CWE-99999', 'severity': 'Medium',
        }, 'python')
        self.assertEqual(result['cwe_id'], 'CWE-99999')
        self.assertEqual(result['cwe_name'], 'Unknown CWE')
        self.assertEqual(result['severity'], 'Medium')

    def test_normalization_adds_centralized_metadata(self):
        result = normalize_findings([{
            'id': 'SC009', 'title': 'Possible OS command injection', 'severity': 'High',
            'line': 8, 'code': 'os.system(command)', 'why': 'dynamic command', 'fix': 'avoid shell',
        }], 'python')[0]
        self.assertEqual(result['rule_id'], 'SC009')
        self.assertEqual(result['cwe_id'], 'CWE-78')
        self.assertEqual(result['cwe_name'], 'OS Command Injection')
        self.assertEqual(result['severity'], 'High')


class RiskScoringTests(unittest.TestCase):
    @staticmethod
    def finding(rule_id, severity, line=1, source='static'):
        return {
            'rule_id': rule_id,
            'language': 'python',
            'cwe_id': 'CWE-89',
            'severity': severity,
            'line': line,
            'code': f'finding_{rule_id}_{line}',
            'source': source,
        }

    def test_empty_scan_has_zero_score_and_informational_level(self):
        risk = calculate_risk([])
        self.assertEqual(risk['score'], 0)
        self.assertEqual(risk['level'], 'Informational')
        self.assertEqual(risk['finding_count'], 0)
        self.assertEqual(risk['distribution'], {
            'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Informational': 0,
        })
        self.assertIn('not CVSS', risk['label'])

    def test_score_uses_severity_and_count_and_caps_at_100(self):
        findings = [
            self.finding('critical', 'Critical'),
            self.finding('high', 'High', 2),
            self.finding('medium', 'Medium', 3),
            self.finding('low', 'Low', 4),
        ]
        risk = calculate_risk(findings)
        self.assertEqual(risk['score'], 97)  # 60 + 25 + 10 + 2
        self.assertEqual(risk['level'], 'Critical')
        self.assertEqual(risk['distribution'], {
            'Critical': 1, 'High': 1, 'Medium': 1, 'Low': 1, 'Informational': 0,
        })
        capped = calculate_risk([self.finding(str(i), 'Critical', i) for i in range(3)])
        self.assertEqual(capped['score'], 100)

    def test_risk_level_thresholds(self):
        self.assertEqual([risk_level_for_score(score) for score in (0, 2, 10, 25, 60, 100)],
                         ['Informational', 'Low', 'Medium', 'High', 'Critical', 'Critical'])

    def test_duplicate_static_findings_count_once_and_ai_is_not_scored(self):
        duplicate = self.finding('SC001', 'High', line=4)
        risk = calculate_risk([duplicate, dict(duplicate), self.finding('AI-1', 'Critical', 9, 'ai')])
        self.assertEqual(risk['finding_count'], 1)
        self.assertEqual(risk['score'], 25)
        self.assertEqual(risk['level'], 'High')
        self.assertEqual(risk['distribution']['High'], 1)
        self.assertEqual(risk['distribution']['Critical'], 0)

    def test_informational_and_unknown_severities_do_not_add_risk(self):
        findings = [
            self.finding('info', 'Informational'),
            self.finding('unknown', 'NotASeverity', line=2),
        ]
        risk = calculate_risk(findings)
        self.assertEqual(risk['score'], 0)
        self.assertEqual(risk['distribution']['Informational'], 2)


if __name__ == '__main__':
    unittest.main()
