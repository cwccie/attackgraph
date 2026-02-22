"""Vulnerability scan parsers."""

from attackgraph.parsers.generic_csv import parse_generic_csv
from attackgraph.parsers.nessus import parse_nessus_csv

__all__ = ["parse_generic_csv", "parse_nessus_csv"]
