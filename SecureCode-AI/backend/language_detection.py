"""Language selection and conservative source-language detection."""
from pathlib import Path
import re

LANGUAGES = ('python', 'java', 'javascript')
EXTENSION_LANGUAGE = {
    '.py': 'python',
    '.java': 'java',
    '.js': 'javascript',
    '.mjs': 'javascript',
    '.cjs': 'javascript',
}


def language_from_extension(filename):
    return EXTENSION_LANGUAGE.get(Path(filename or '').suffix.lower())


def detect_source_language(source_code):
    """Return a confident language, 'mixed', or None for ambiguous source text."""
    source = source_code[:200_000]
    scores = {'python': 0, 'java': 0, 'javascript': 0}
    patterns = {
        'python': [
            (r'^\s*def\s+\w+\s*\(', 4), (r'^\s*class\s+\w+\s*:', 4),
            (r'^\s*from\s+[\w.]+\s+import\s+', 3), (r'^\s*import\s+(?!java\.)[\w.]+', 2),
            (r'^\s*if\s+__name__\s*==', 5), (r'^\s*(?:if|elif|for|while|with|try|except)\b[^\n]*:\s*$', 2),
            (r'\b(?:None|True|False)\b', 1), (r'\bf["\']', 2),
        ],
        'java': [
            (r'^\s*package\s+[\w.]+\s*;', 6), (r'^\s*import\s+java\.', 6),
            (r'\bpublic\s+(?:static\s+)?(?:class|interface|enum|record)\s+\w+', 5),
            (r'\bSystem\.out\.println\s*\(', 3),
            (r'\b(?:String|Integer|Boolean|HashMap|ArrayList)\s+\w+\s*(?:=|;)', 2),
        ],
        'javascript': [
            (r'^\s*(?:const|let|var)\s+\w+\s*=', 4), (r'=>', 3),
            (r'\b(?:require\s*\(|module\.exports\b|export\s+(?:default|const|function))', 5),
            (r'\bconsole\.(?:log|error|warn)\s*\(', 2),
            (r'\b(?:undefined|async\s+function)\b', 1),
            (r'\b(?:document|window)\.', 2),
        ],
    }
    for language, tests in patterns.items():
        scores[language] = sum(weight for pattern, weight in tests if re.search(pattern, source, re.M))

    ranked = sorted(scores.items(), key=lambda entry: entry[1], reverse=True)
    if ranked[0][1] < 3:
        return None
    if sum(score >= 3 for _language, score in ranked) > 1:
        return 'mixed'
    if ranked[0][1] == ranked[1][1]:
        return None
    return ranked[0][0]


def detect_language(source_code, filename=None, selected='auto'):
    """Resolve explicit selection or detection for Auto-detect only.

    Manual choices are returned as selected; callers separately compare source
    and extension signals and request confirmation on a mismatch.
    """
    selected = (selected or 'auto').strip().lower()
    if selected != 'auto':
        return selected if selected in LANGUAGES else None

    by_extension = language_from_extension(filename)
    if by_extension:
        return by_extension
    detected = detect_source_language(source_code)
    return detected if detected in LANGUAGES else None
