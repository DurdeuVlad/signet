import unittest
from scripts.code_budget import calculate, documentation


def file(path, additions, status='modified', **extra):
    return {'filename': path, 'additions': additions, 'status': status,
            'sha': 'synthetic', 'patch': 'text', **extra}


class CodeBudgetTests(unittest.TestCase):
    def test_docs_and_code(self):
        self.assertTrue(documentation('docs/design.md'))
        self.assertFalse(documentation('src/design.md'))
        self.assertEqual(calculate([file('README.md', 900), file('src/main.rs', 500),
                                    file('.github/workflows/ci.yml', 1)], None), 501)

    def test_deletions_do_not_offset(self):
        self.assertEqual(calculate([file('src/a.rs', 0, 'removed'),
                                    file('tests/a.rs', 500)], None), 500)

    def test_docs_renamed_to_code_counts_all_lines(self):
        entry = file('src/a.rs', 0, 'renamed', previous_filename='docs/a.md')
        self.assertEqual(calculate([entry], lambda _: b'a\nb\n'), 2)

    def test_missing_patch_binary_fails_closed(self):
        entry = file('src/a.bin', 0)
        del entry['patch']
        with self.assertRaises(ValueError):
            calculate([entry], lambda _: b'\0binary')

    def test_missing_patch_counts_whole_file(self):
        entry = file('src/hidden.rs', 0)
        del entry['patch']
        self.assertEqual(calculate([entry], lambda _: b'line\n' * 501), 501)


if __name__ == '__main__':
    unittest.main()
