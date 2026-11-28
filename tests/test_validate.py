"""Negative cases use disposable files and simulated HTTP responses."""

from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from scripts import validate


class RepositoryValidation(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory(prefix=".fixture-", dir=validate.ROOT / "tests")
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        for name in ("README.md", "SECURITY.md", "LICENSE"):
            shutil.copyfile(validate.ROOT / name, self.root / name)
        shutil.copytree(validate.ROOT / "templates", self.root / "templates")

    def rewrite(self, path, original, replacement):
        file = self.root / path
        text = file.read_text(encoding="utf-8")
        self.assertIn(original, text)
        file.write_text(text.replace(original, replacement, 1), encoding="utf-8")

    def append_readme(self, value):
        with (self.root / "README.md").open("a", encoding="utf-8") as document:
            document.write("\n" + value + "\n")

    def expect_error(self, fragment):
        errors, _ = validate.validate_repository(self.root)
        self.assertTrue(any(fragment in error for error in errors), errors)

    def test_reference_accepts_documented_templates_and_urls(self):
        errors, external = validate.validate_repository(self.root)
        self.assertEqual(errors, [])
        self.assertIn("https://voxnoc.com/readiness-check", external)

    def test_each_point_has_inspection_command_and_related_voxnoc_url(self):
        readme = (self.root / "README.md").read_text(encoding="utf-8")
        for section in readme.split("\n## ")[1:16]:
            with self.subTest(title=section.splitlines()[0]):
                self.assertIn("```sh\n", section)
                self.assertIn("](https://voxnoc.com/", section)

    def test_sample_alternative_port_and_retry_values_are_valid(self):
        name = "templates/asterisk-sip.local.example"
        self.rewrite(name, "port = 5060", "port = 5080")
        self.rewrite(name, "maxretry = 5", "maxretry = 7")
        self.assertEqual(validate.validate_repository(self.root)[0], [])

    def test_enabled_sip_jail_is_rejected(self):
        self.rewrite("templates/asterisk-sip.local.example", "enabled = false", "enabled = true")
        self.expect_error("must ship disabled")

    def test_bad_ini_is_reported(self):
        self.rewrite("templates/asterisk-sip.local.example", "filter = asterisk", "filter")
        self.expect_error("Source contains parsing errors")

    def test_ufw_command_must_remain_commented(self):
        self.rewrite("templates/ufw-baseline.sh.example", "# sudo ufw", "sudo ufw")
        self.expect_error("every example line to be commented")

    def test_ufw_must_remain_a_dry_run(self):
        self.rewrite("templates/ufw-baseline.sh.example", " --dry-run", "")
        self.expect_error("must use --dry-run")

    def test_ufw_must_keep_approved_source_placeholders(self):
        self.rewrite("templates/ufw-baseline.sh.example", '"$SIP_PEER_CIDR"', "any")
        self.expect_error("four source-scoped rules")

    def test_tmpfiles_wrong_field_count_is_rejected(self):
        self.rewrite("templates/magnusbilling-runtime.conf.example", "mysql mysql - -", "mysql mysql -")
        self.expect_error("seven fields")

    def test_tmpfiles_world_writable_mode_is_rejected(self):
        self.rewrite("templates/magnusbilling-runtime.conf.example", "0750", "0777")
        self.expect_error("must lack write access")

    def test_pjsip_invalid_bind_port_is_rejected(self):
        self.rewrite("templates/pjsip-nat.conf.example", ":5060", ":99999")
        self.expect_error("valid bind port")

    def test_pjsip_ip_outside_documentation_range_is_rejected(self):
        self.rewrite("templates/pjsip-nat.conf.example", "198.51.100.10", "10.12.0.31")
        self.expect_error("in documentation space")

    def test_pjsip_uncommented_assignment_is_rejected(self):
        self.rewrite("templates/pjsip-nat.conf.example", "; protocol", "protocol")
        self.expect_error("every example line to be commented")

    def test_missing_template_is_rejected(self):
        (self.root / "templates/pjsip-nat.conf.example").unlink()
        self.expect_error("templates/pjsip-nat.conf.example")

    def test_missing_relative_link_is_rejected(self):
        self.append_readme("[broken](templates/absent.example)")
        self.expect_error("missing local target")

    def test_parent_path_is_rejected(self):
        self.append_readme("[escape](../../README.md)")
        self.expect_error("outside the repository")

    def test_same_page_anchor_is_resolved(self):
        self.append_readme("[return to SSH](#3-verify-ssh-service-and-socket-policy)")
        self.assertEqual(validate.validate_repository(self.root)[0], [])

    def test_bad_markdown_anchor_is_rejected(self):
        self.append_readme("[absent heading](#nonexistent)")
        self.expect_error("missing local Markdown heading")

    def test_insecure_url_is_rejected_before_online_checks(self):
        self.append_readme("[insecure](http://voxnoc.com/readiness-check)")
        self.expect_error("insecure link")

    def test_example_contents_are_not_treated_as_markdown_links(self):
        self.append_readme("```sh\n[example](invalid-not-a-link)\n```")
        self.assertEqual(validate.validate_repository(self.root)[0], [])


class OnlineCheck(unittest.TestCase):
    @patch("scripts.validate.build_opener")
    def test_http_error_is_a_failure(self, build_opener):
        url = "https://www.example.com/absent"
        build_opener.return_value.open.side_effect = HTTPError(url, 404, "Not found", {}, None)
        self.assertEqual(validate.check_http(url), (False, f"404 {url}"))


if __name__ == "__main__":
    unittest.main()
