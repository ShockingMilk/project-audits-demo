import unittest

from audit.validation import (
    validate_repository_config,
    validate_report,
    ValidationError,
)


class ValidationTests(unittest.TestCase):

    def test_valid_configuration(self):

        config = {
            "repositories": [
                {
                    "name": "sample",
                    "path": "../examples/sample",
                    "enabled": True,
                }
            ]
        }

        validate_repository_config(config)

    def test_missing_repositories(self):

        with self.assertRaises(ValidationError):
            validate_repository_config({})

    def test_duplicate_repository_names(self):

        config = {
            "repositories": [
                {"name": "sample", "path": "a"},
                {"name": "sample", "path": "b"},
            ]
        }

        with self.assertRaises(ValidationError):
            validate_repository_config(config)

    def test_invalid_enabled_value(self):

        config = {
            "repositories": [
                {
                    "name": "sample",
                    "path": "a",
                    "enabled": "yes",
                }
            ]
        }

        with self.assertRaises(ValidationError):
            validate_repository_config(config)

    def test_invalid_report(self):

        with self.assertRaises(ValidationError):
            validate_report({})


if __name__ == "__main__":
    unittest.main()