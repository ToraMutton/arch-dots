import unittest

from agent_health.parsers import ParseProblem, front_matter, parse_json, parse_jsonc, parse_toml, strip_jsonc
from agent_health.sanitize import clean, describe_argv, display_path, endpoint, redact


class Parsers(unittest.TestCase):
    def test_valid_formats(self):
        self.assertEqual(parse_json(b'{"a": [1, true]}'), {"a": [1, True]})
        self.assertEqual(parse_toml(b'[a]\nb = "c"'), {"a": {"b": "c"}})
        self.assertEqual(parse_json(b'\xef\xbb\xbf{"a": 1}'), {"a": 1})

    def test_jsonc_comments_and_trailing_commas(self):
        text = b'// top\n{ /* x */ "a": [1, 2, /* y */ ], // end\n "b": {"c": 1,}, }'
        self.assertEqual(parse_jsonc(text), {"a": [1, 2], "b": {"c": 1}})

    def test_jsonc_leaves_strings_alone(self):
        value = {"url": "https://a.example/x", "glob": "src/**/*.ts", "odd": ",] ,} /* no */ // no", "esc": 'q " // \\'}
        import json
        self.assertEqual(parse_jsonc(json.dumps(value).encode()), value)

    def test_jsonc_keeps_positions(self):
        text = '{\n// c\n"a": /* b\nc */ 1}'
        self.assertEqual(len(strip_jsonc(text)), len(text))
        self.assertEqual(strip_jsonc(text).count("\n"), text.count("\n"))

    def test_broken_input_raises_without_quoting_it(self):
        cases = [(parse_json, b'{"token": "hunter2hunter2"'), (parse_json, b"[1]"), (parse_json, b"\xff\xfe"), (parse_json, b'{"a": 1,}'),
                 (parse_jsonc, b'{"a": 1 /* open'), (parse_jsonc, b'{"a" "hunter2hunter2"}'), (parse_jsonc, b"[" * 100000),
                 (parse_toml, b"token = hunter2hunter2"), (parse_toml, b"a = 1\na = 2")]
        for parser, data in cases:
            with self.subTest(data=data[:30]), self.assertRaises(ParseProblem) as caught:
                parser(data)
            self.assertNotIn("hunter2", str(caught.exception))

    def test_front_matter(self):
        fields = front_matter("---\nname: x\nAllowed-Tools: Bash(*)\nhooks:\n  Stop:\n    - a\n---\nbody: no\n")
        self.assertEqual(fields["allowed-tools"], "Bash(*)")
        self.assertIn("Stop", fields["hooks"])
        self.assertNotIn("body", fields)
        self.assertEqual(front_matter("name: x"), {})
        self.assertEqual(front_matter("---\nname: x\nnever closed"), {})


class Sanitize(unittest.TestCase):
    def test_control_characters_are_escaped(self):
        text = clean("a\x1b[31mb\x07\u202ec\x9b\u200bd\ne")
        self.assertTrue(text.isprintable())
        self.assertIn("\\x1b", text)
        self.assertIn("\\u{202e}", text)

    def test_secrets_are_redacted(self):
        secrets = ["Bearer abcdef123456789", "https://user:pa55word@host.example/x", "--api-key s3cretvalue", "TOKEN=s3cretvalue",
                   '"password": "s3cret value"', "sk-abcdefghijklmnop1234", "ghp_abcdefghijklmnopqrst1234",
                   "https://h.example/p?sig=s3cretvalue", "eyJhbGciOiJI.eyJzdWIiOiIx.c2ln", "a1" * 20]
        for secret in secrets:
            with self.subTest(secret=secret):
                shown = redact(secret)
                self.assertIn("[redacted]", shown)
                for part in ("abcdef123", "pa55word", "s3cret", "abcdefghij", "eyJzdWIi", "a1a1a1"):
                    self.assertNotIn(part, shown)

    def test_ordinary_text_is_kept(self):
        self.assertEqual(redact("run npm test in src/app"), "run npm test in src/app")

    def test_endpoint_keeps_only_the_host(self):
        self.assertEqual(endpoint("https://u:p@mcp.example:8443/path/SECRET?k=v#f"), "https://mcp.example:8443")
        self.assertEqual(endpoint("nonsense"), "(URL without a host)")
        self.assertEqual(endpoint("http://[broken"), "(unparseable URL)")

    def test_command_lines_hide_arguments_that_may_be_secret(self):
        shown = describe_argv(["npx", "-y", "pkg@1.0.0", "--token", "s3cret", "--key=s3cret", "-H", "X: s3cret", "https://h.example/s3cret"])
        self.assertNotIn("s3cret", shown)
        self.assertIn("pkg@1.0.0", shown)
        self.assertIn("https://h.example", shown)

    def test_home_is_shortened_only_at_a_path_boundary(self):
        self.assertEqual(display_path("/home/u/x", "/home/u"), "~/x")
        self.assertEqual(display_path("/home/user2/x", "/home/u"), "/home/user2/x")


if __name__ == "__main__":
    unittest.main()
