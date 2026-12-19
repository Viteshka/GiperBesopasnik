import unittest
from pathlib import Path

from report import PROJECT_ROOT, is_training_file


class TrainingLabelsTests(unittest.TestCase):
    def test_only_project_fixtures_are_labelled(self):
        repository = "https://github.com/Viteshka/GiperBesopasnik/tree/main"
        fixture = "benchmarks/training/source.py"
        self.assertTrue(is_training_file(repository + ":" + fixture, repository))
        self.assertTrue(is_training_file(fixture, repository))
        self.assertTrue(is_training_file(str(PROJECT_ROOT / fixture), None))
        self.assertFalse(is_training_file(str(Path("another-project") / fixture), None))
        self.assertFalse(is_training_file(fixture, "https://github.com/other/project"))
        self.assertFalse(is_training_file("benchmarks/training/other.py", repository))
