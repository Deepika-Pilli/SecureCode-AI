import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from backend import ai_service


class SecureFixServiceTests(unittest.TestCase):
    @staticmethod
    def finding(language, rule_id, line, code):
        return {
            'rule_id': rule_id,
            'title': 'Representative unsafe pattern',
            'language': language,
            'severity': 'High',
            'cwe_id': 'CWE-89',
            'line': line,
            'code': code,
            'why': 'The input may be unsafe.',
            'fix': 'Use the language-specific safe API.',
            'source': 'static',
        }

    @staticmethod
    def mocked_client(content):
        client = Mock()
        client.chat.completions.create.return_value = SimpleNamespace(choices=[
            SimpleNamespace(message=SimpleNamespace(content=content))
        ])
        return client

    def test_generates_language_aware_suggestions_for_all_supported_languages(self):
        examples = [
            ('python', 'SC001', 2, 'cursor.execute(query + user_id)', 'cursor.execute(query, (user_id,))'),
            ('java', 'JAVA001', 4, 'stmt.executeQuery(query)', 'PreparedStatement ps = connection.prepareStatement(sql);'),
            ('javascript', 'JS001', 3, 'db.query(sql + userId)', 'db.query(sql, [userId])'),
        ]
        for language, rule_id, line, original, suggestion in examples:
            with self.subTest(language=language):
                finding = self.finding(language, rule_id, line, original)
                content = json.dumps({'fixes': [{
                    'finding_id': 'F1',
                    'suggested_code': suggestion,
                    'explanation': f'Replaces unsafe construction with a {language}-appropriate safe form.',
                }]})
                client = self.mocked_client(content)
                source = f'context in {language}\n{original}\n'
                with patch.dict(os.environ, {'GROQ_API_KEY': 'test-key-not-a-real-secret'}):
                    with patch.object(ai_service, 'Groq', return_value=client) as groq:
                        result = ai_service.generate_secure_fixes(source, [finding], language)

                self.assertTrue(result['available'])
                self.assertEqual(len(result['fixes']), 1)
                fix = result['fixes'][0]
                self.assertEqual(fix['original_code'], original)
                self.assertEqual(fix['suggested_code'], suggestion)
                self.assertEqual(fix['line'], line)
                self.assertEqual(fix['source'], 'ai')
                self.assertTrue(fix['available'])
                groq.assert_called_once_with(api_key='test-key-not-a-real-secret', timeout=20.0, max_retries=0)

                call_args = client.chat.completions.create.call_args.kwargs
                prompt = json.loads(call_args['messages'][1]['content'])
                self.assertEqual(prompt['language'], language)
                self.assertEqual(prompt['static_findings'][0]['finding_id'], 'F1')
                self.assertEqual(prompt['static_findings'][0]['original_code'], original)
                self.assertEqual(call_args['model'], 'openai/gpt-oss-120b')
                self.assertEqual(call_args['response_format'], {'type': 'json_object'})

    def test_returns_a_separate_fix_for_each_static_finding(self):
        findings = [
            self.finding('python', 'SC002', 1, "API_KEY = 'hardcoded'"),
            self.finding('python', 'SC006', 5, 'requests.get(url, verify=False)'),
        ]
        content = json.dumps({'fixes': [
            {'finding_id': 'F1', 'suggested_code': 'API_KEY = os.environ["API_KEY"]', 'explanation': 'Loads the secret from configuration.'},
            {'finding_id': 'F2', 'suggested_code': 'requests.get(url, verify=True)', 'explanation': 'Restores certificate verification.'},
        ]})
        client = self.mocked_client(content)
        with patch.dict(os.environ, {'GROQ_API_KEY': 'test-key'}):
            with patch.object(ai_service, 'Groq', return_value=client):
                result = ai_service.generate_secure_fixes('source text', findings, 'python')

        self.assertTrue(result['available'])
        self.assertEqual([item['finding_id'] for item in result['fixes']], ['F1', 'F2'])
        self.assertEqual([item['rule_id'] for item in result['fixes']], ['SC002', 'SC006'])
        self.assertEqual([item['line'] for item in result['fixes']], [1, 5])

    def test_missing_api_key_returns_per_finding_fallback_without_provider_call(self):
        finding = self.finding('java', 'JAVA001', 8, 'statement.executeQuery(sql)')
        with patch.dict(os.environ, {'GROQ_API_KEY': ''}):
            with patch.object(ai_service, 'Groq') as groq:
                result = ai_service.generate_secure_fixes('source', [finding], 'java')

        self.assertFalse(result['available'])
        self.assertIn('not configured', result['message'])
        self.assertEqual(len(result['fixes']), 1)
        self.assertFalse(result['fixes'][0]['available'])
        self.assertEqual(result['fixes'][0]['original_code'], finding['code'])
        groq.assert_not_called()

    def test_timeout_and_provider_errors_are_graceful(self):
        finding = self.finding('javascript', 'JS002', 2, 'eval(payload)')
        for error in (TimeoutError('timeout detail'), RuntimeError('quota detail')):
            with self.subTest(error=type(error).__name__):
                with patch.dict(os.environ, {'GROQ_API_KEY': 'test-key'}):
                    with patch.object(ai_service, 'Groq', side_effect=error):
                        result = ai_service.generate_secure_fixes('source', [finding], 'javascript')
                self.assertFalse(result['available'])
                self.assertTrue(result['message'])
                self.assertNotIn('detail', result['message'])
                self.assertFalse(result['fixes'][0]['available'])

    def test_rate_limit_status_is_classified_and_reported(self):
        class FakeRateLimitError(Exception):
            status_code = 429

        finding = self.finding('python', 'SC001', 2, 'cursor.execute(query + value)')
        with patch.dict(os.environ, {'GROQ_API_KEY': 'gsk_fake_key_for_test_only'}):
            with patch.object(ai_service, 'Groq', side_effect=FakeRateLimitError('rate limit reached; try again in 9 minutes.')):
                result = ai_service.generate_secure_fixes('source', [finding], 'python')

        self.assertFalse(result['available'])
        self.assertEqual(result['failure_type'], 'rate_limit')
        self.assertIn('quota or rate limit', result['message'])
        self.assertIn('9 minutes', result['message'])

    def test_provider_logs_status_and_error_but_redacts_key_and_source(self):
        class FakeRateLimitError(Exception):
            status_code = 429

        key = 'gsk_fake_sensitive_key_123456'
        source = "password = 'private-test-source'"
        finding = self.finding('python', 'SC002', 1, source)
        error = FakeRateLimitError(f'provider quota failure for key={key}; echoed source={source}')
        with patch.dict(os.environ, {'GROQ_API_KEY': key}):
            with patch.object(ai_service, 'Groq', side_effect=error):
                with self.assertLogs('backend.ai_service', level='WARNING') as captured:
                    result = ai_service.analyze_code(source, [finding], 'python')
                    fix_result = ai_service.generate_secure_fixes(source, [finding], 'python')

        logged = '\n'.join(captured.output)
        self.assertIn('http_status=429', logged)
        self.assertIn('provider quota failure', logged)
        self.assertNotIn(key, logged)
        self.assertNotIn(source, logged)
        self.assertEqual(result['failure_type'], 'rate_limit')
        self.assertEqual(fix_result['failure_type'], 'rate_limit')

    def test_malformed_and_incomplete_provider_responses_fall_back_safely(self):
        finding = self.finding('python', 'SC003', 7, 'eval(payload)')
        for content in ('not-json', json.dumps({'unexpected': []}), json.dumps({'fixes': [
            {'finding_id': 'F1', 'suggested_code': 'eval(payload)', 'explanation': 'No change.'}
        ]})):
            with self.subTest(content=content[:20]):
                client = self.mocked_client(content)
                with patch.dict(os.environ, {'GROQ_API_KEY': 'test-key'}):
                    with patch.object(ai_service, 'Groq', return_value=client):
                        result = ai_service.generate_secure_fixes('source', [finding], 'python')
                self.assertFalse(result['available'])
                self.assertEqual(len(result['fixes']), 1)
                self.assertFalse(result['fixes'][0]['available'])
                self.assertEqual(result['fixes'][0]['suggested_code'], '')

    def test_empty_or_ai_only_findings_skip_provider(self):
        ai_finding = self.finding('python', 'AI-1', 1, 'AI observation')
        ai_finding['source'] = 'ai'
        with patch.dict(os.environ, {'GROQ_API_KEY': 'test-key'}):
            with patch.object(ai_service, 'Groq') as groq:
                empty = ai_service.generate_secure_fixes('', [], 'python')
                ai_only = ai_service.generate_secure_fixes('source', [ai_finding], 'python')

        self.assertEqual(empty['fixes'], [])
        self.assertEqual(ai_only['fixes'], [])
        self.assertFalse(empty['available'])
        groq.assert_not_called()

    def test_markdown_fences_are_removed_from_suggestions(self):
        finding = self.finding('python', 'SC001', 3, 'cursor.execute(sql + value)')
        content = json.dumps({'fixes': [{
            'finding_id': 'F1',
            'suggested_code': '```python\ncursor.execute(sql, (value,))\n```',
            'explanation': 'Binds the value as data.',
        }]})
        client = self.mocked_client(content)
        with patch.dict(os.environ, {'GROQ_API_KEY': 'test-key'}):
            with patch.object(ai_service, 'Groq', return_value=client):
                result = ai_service.generate_secure_fixes('source', [finding], 'python')

        self.assertEqual(result['fixes'][0]['suggested_code'], 'cursor.execute(sql, (value,))')


if __name__ == '__main__':
    unittest.main()
