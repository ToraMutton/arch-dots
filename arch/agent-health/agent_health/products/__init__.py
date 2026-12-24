"""One module per supported product.

Each module exposes ID, LABEL, collect_global(scan) and collect_project(scan, project).
To support another product, add a module and list it here and in config.PRODUCTS.
"""

from . import claude, codex, gemini, shared, zed

# Order matters: shared skills are recorded first so links from product
# directories are recognised as the same skill.
ALL = (shared, claude, codex, gemini, zed)
