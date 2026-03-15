"""
Read IP files (xlsx, xls, csv) and filter Pakistan IPs.
"""
import os
from typing import List, Tuple

import pandas as pd


def read_and_filter_pakistan_ips(file_path: str) -> Tuple[List, List]:
    """
    Read file and extract Pakistan IPs.
    Returns:
        (all_rows, pakistan_rows)
        - all_rows: list of (idx, ip, geo) for all rows
        - pakistan_rows: list of (idx, ip) for Pakistan only
    """
    ext = os.path.splitext(file_path)[1].lower()
    if ext not in (".xlsx", ".xls", ".csv"):
        raise ValueError(f"Unsupported format: {ext}. Use Excel (.xlsx, .xls) or CSV (.csv)")
    all_rows = []
    pakistan_rows = []

    if ext in [".xlsx", ".xls"]:
        df = pd.read_excel(file_path)
        geo_col, ip_col = _find_columns(df, ["geo", "location", "country"], ["ip"])
        for idx, row in df.iterrows():
            ip = str(row[ip_col]).strip()
            geo = str(row.get(geo_col, "")).strip() if geo_col else ""
            all_rows.append((idx, ip, geo))
            if _is_pakistan(geo_col, geo):
                pakistan_rows.append((idx, ip))

    else:  # .csv
        try:
            df = pd.read_csv(file_path, encoding="utf-8")
        except UnicodeDecodeError:
            df = pd.read_csv(file_path, encoding="latin1")
        geo_col, ip_col = _find_columns(df, ["geo", "location", "country"], ["ip"])
        for idx, row in df.iterrows():
            ip = str(row[ip_col]).strip()
            geo = str(row.get(geo_col, "")).strip() if geo_col else ""
            all_rows.append((idx, ip, geo))
            if _is_pakistan(geo_col, geo):
                pakistan_rows.append((idx, ip))

    return all_rows, pakistan_rows


def _find_columns(df, geo_keywords: list, ip_keywords: list) -> tuple:
    geo_col = ip_col = None
    for col in df.columns:
        cs = str(col).lower()
        if any(k in cs for k in geo_keywords):
            geo_col = col
        if any(k in cs for k in ip_keywords):
            ip_col = col
    if not ip_col:
        ip_col = df.columns[0]
    return geo_col, ip_col


def _is_pakistan(geo_col, geo: str) -> bool:
    if not geo_col:
        return True
    return "pakistan" in geo.lower()
