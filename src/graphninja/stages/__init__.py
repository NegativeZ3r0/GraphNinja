"""Pipeline stages 1 and 2 (CPG generation and PR taint slicing)."""

from graphninja.stages.cpg_builder import build_feature_branch_cpg, count_cpp_files
from graphninja.stages.taint_slicer import extract_pr_taint_slices

__all__ = ["build_feature_branch_cpg", "count_cpp_files", "extract_pr_taint_slices"]
