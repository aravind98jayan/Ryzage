import os
import unittest


class BenchFiles(unittest.TestCase):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def test_bench_files_exist_and_compile(self):
        py = os.path.join(self.root, "packaging", "render_bench.py")
        self.assertTrue(os.path.exists(os.path.join(self.root, "packaging", "render_bench.bat")))
        compile(open(py, encoding="utf-8").read(), py, "exec")


if __name__ == "__main__":
    unittest.main()
