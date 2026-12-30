"""Make the cloud_asset_discovery package root importable for its isolated provider tests.

The provider modules intentionally use package-root imports (config, core, models,
providers, security). Keep this path scoped to this test directory rather than
changing the repository-wide PYTHONPATH.
"""
from pathlib import Path
import sys

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
package_root = str(PACKAGE_ROOT)
if package_root not in sys.path:
    sys.path.insert(0, package_root)
